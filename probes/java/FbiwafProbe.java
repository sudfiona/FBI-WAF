package fbiwaf;

import java.io.*;
import java.lang.instrument.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.locks.ReentrantLock;

/** Java 17 explicit integration hooks. The premain transformer is a no-op. */
public final class FbiwafProbe implements AutoCloseable {
  private final String site, probe;
  private final Path spool;
  private final long maxBytes;
  private final int maxCount;
  private final FileChannel ownerChannel;
  private final FileLock ownerLock;
  private final ReentrantLock writer = new ReentrantLock(), flusher = new ReentrantLock();
  private volatile Relay relay;
  private volatile boolean closed;
  private record Relay(String url, String token) { }
  private static final ScheduledExecutorService DEADLINES = deadlineExecutor();
  private static ScheduledExecutorService deadlineExecutor() {
    ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, task -> {
      Thread thread = new Thread(task, "fbiwaf-relay-deadline"); thread.setDaemon(true); return thread;
    });
    executor.setRemoveOnCancelPolicy(true);
    return executor;
  }

  public FbiwafProbe(String site, String probe, String spool, long maxBytes, int maxCount) throws IOException {
    if (site == null || probe == null || !site.matches("[A-Za-z0-9_.-]{1,64}") || !probe.matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException("invalid probe identity");
    if (maxBytes < 1024 || maxBytes > 1073741824 || maxCount < 1 || maxCount > 100000) throw new IllegalArgumentException("invalid spool cap");
    this.site = site; this.probe = probe; this.spool = Paths.get(spool).toAbsolutePath().normalize(); this.maxBytes = maxBytes; this.maxCount = maxCount;
    try { Files.createDirectories(this.spool, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))); }
    catch (UnsupportedOperationException ignored) { Files.createDirectories(this.spool); }
    if (Files.isSymbolicLink(this.spool)) throw new IOException("spool must not be a symlink");
    try {
      for (PosixFilePermission permission : Files.getPosixFilePermissions(this.spool))
        if (permission.name().contains("GROUP") || permission.name().contains("OTHERS")) throw new IOException("spool must be private");
    } catch (UnsupportedOperationException ignored) { /* Windows: administrator must enforce private ACLs. */ }
    FileChannel channel = FileChannel.open(this.spool.resolve(".writer.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    FileLock lock;
    try {
      lock = channel.tryLock();
      if (lock == null) throw new IOException("spool already has a writer");
    } catch (IOException | RuntimeException error) {
      channel.close(); throw new IOException("cannot acquire exclusive spool ownership", error);
    }
    ownerChannel = channel; ownerLock = lock;
  }

  /** Configure the host-local Go relay and perform one bounded management flush. */
  public void relayTo(String loopbackURL, String bearerToken) {
    URI uri = URI.create(loopbackURL);
    if (!"http".equals(uri.getScheme()) || !("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost())) || uri.getPort() < 1 || uri.getPort() > 65535 || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null || !(uri.getPath().isEmpty() || "/".equals(uri.getPath()))) throw new IllegalArgumentException("relay must use explicit loopback HTTP origin");
    if (bearerToken == null || bearerToken.length() < 32 || bearerToken.length() > 4096 || !bearerToken.matches("[!-~]+")) throw new IllegalArgumentException("invalid relay token");
    relay = new Relay(loopbackURL.replaceAll("/+$", "") + "/event", bearerToken); flushPending();
  }

  /** Strict telemetry API: persistence failures are reported to its caller; no network I/O. */
  public void event(String hook, int risk, String statement, String path) throws Exception {
    if (hook == null || hook.length() > 128 || risk < 1 || risk > 5 || statement == null || statement.length() > 65536 || path == null || path.length() > 4096) throw new IllegalArgumentException("invalid event");
    String id = "evt_" + UUID.randomUUID().toString().replace("-", "");
    String trace = "java-" + UUID.randomUUID().toString().replace("-", "");
    String safe = statement.isEmpty() ? "" : ",\"statement\":\"sha256:" + digest(statement) + "\"";
    String body = "{\"event_id\":\"" + id + "\",\"occurred_at\":" + Instant.now().getEpochSecond() + ",\"trace_id\":\"" + trace + "\",\"probe_id\":\"" + probe + "\",\"site_id\":\"" + site + "\",\"runtime\":\"java\",\"app_pid\":\"" + ProcessHandle.current().pid() + "\",\"hook_type\":\"" + esc(hook) + "\",\"risk_level\":" + risk + safe + (path.isEmpty() ? "" : ",\"path\":\"" + esc(path) + "\"") + "}";
    persist(id, body.getBytes(StandardCharsets.UTF_8));
  }
  public void jdbc(String sql) throws Exception {
    if (sql == null || sql.length() > 65536) throw new IllegalArgumentException("invalid SQL observation");
    event("sql_exec", sql.matches("(?is).*union\\s+select|.*\\bor\\s+1=1\\b.*") ? 4 : 2, sql, "");
  }
  public <T> T jdbc(String sql, Callable<T> operation) throws Exception { observe(() -> jdbc(sql)); return operation.call(); }
  public void command(String name, String... args) throws Exception {
    String base = name.replace('\\', '/'); base = base.substring(base.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
    int risk = Set.of("sh", "bash", "dash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe").contains(base) ? 4 : 2;
    event("command_exec", risk, name, "");
  }
  public void fileWrite(String path) throws Exception { event("file_write", 2, "", path); }
  public void writeFile(Path path, byte[] data) throws Exception { observe(() -> fileWrite(path.toString())); Files.write(path, data); }
  public void deserialize(byte[] data) throws Exception {
    if (data == null || data.length > 65536) throw new IllegalArgumentException("invalid deserialization observation");
    event("unserialize", 4, new String(data, StandardCharsets.ISO_8859_1), "payload");
  }
  public <T> T deserialize(byte[] data, Callable<T> operation) throws Exception { observe(() -> deserialize(data)); return operation.call(); }

  private interface Observation { void run() throws Exception; }
  private static void observe(Observation observation) {
    try { observation.run(); }
    catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
    catch (Exception | LinkageError ignored) { /* Only the probe runs inside this boundary. */ }
  }

  private void persist(String id, byte[] body) throws IOException {
    if (!writer.tryLock()) throw new IOException("probe writer busy");
    Path tmp = null;
    try {
      if (closed) throw new IOException("probe closed");
      int count = 0, scanned = 0; long total = 0;
      try (DirectoryStream<Path> files = Files.newDirectoryStream(spool)) {
        for (Path file : files) {
          if (++scanned > maxCount + 2) throw new IOException("probe spool scan cap");
          String name = file.getFileName().toString();
          if (!name.endsWith(".json") && !name.endsWith(".tmp")) continue;
          if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw new IOException("invalid spool entry");
          count++; total += Files.size(file);
          if (count >= maxCount || total > maxBytes - body.length) throw new IOException("probe spool full");
        }
      }
      if (body.length > maxBytes) throw new IOException("probe event exceeds spool cap");
      Path candidate = spool.resolve(id + ".tmp"), target = spool.resolve(id + ".json");
      // Ownership begins only after CREATE_NEW succeeds; never unlink a pre-existing temp file.
      try (FileChannel out = FileChannel.open(candidate, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
        tmp = candidate;
        ByteBuffer bytes = ByteBuffer.wrap(body); while (bytes.hasRemaining()) out.write(bytes);
        out.force(true);
      }
      Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
      tmp = null;
    } finally {
      try { if (tmp != null) Files.deleteIfExists(tmp); }
      finally { writer.unlock(); }
    }
  }

  /** Limits apply to one management call, including failed attempts and directory entries. */
  public record FlushLimits(int maxEvents, int maxMillis, int maxFileBytes, int maxResponseBytes, int maxScannedFiles) {
    public FlushLimits {
      if (maxEvents < 1 || maxEvents > 32 || maxMillis < 1 || maxMillis > 5000 || maxFileBytes < 1 || maxFileBytes > 131072 || maxResponseBytes < 1 || maxResponseBytes > 65536 || maxScannedFiles < 1 || maxScannedFiles > 4096) throw new IllegalArgumentException("invalid flush limits");
    }
  }
  public record FlushResult(int attempted, int acknowledged) { }
  public FlushResult flushPending() { return flushPending(new FlushLimits(8, 1000, 32768, 8192, 256)); }
  public FlushResult flushPending(FlushLimits limits) {
    Objects.requireNonNull(limits);
    Relay destination = relay;
    if (closed || destination == null || !flusher.tryLock()) return new FlushResult(0, 0);
    int attempted = 0, acknowledged = 0, scanned = 0;
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limits.maxMillis());
    try (DirectoryStream<Path> files = Files.newDirectoryStream(spool)) {
      for (Path file : files) {
        if (++scanned > limits.maxScannedFiles() || attempted >= limits.maxEvents() || System.nanoTime() >= deadline) break;
        String name = file.getFileName().toString();
        if (!name.matches("evt_[a-f0-9]{32}\\.json")) continue;
        attempted++;
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > limits.maxFileBytes()) break;
        byte[] body;
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) { body = readBounded(in, limits.maxFileBytes(), deadline); }
        String id = name.substring(0, name.length() - 5);
        Object parsed = Json.parse(decode(body));
        if (!(parsed instanceof Map<?, ?> event) || !id.equals(event.get("event_id"))) break;
        if (!deliver(destination, body, id, limits, deadline)) break;
        Files.delete(file); acknowledged++;
      }
    } catch (Exception ignored) { /* Preserve all files without an exact successful ACK. */ }
    finally { flusher.unlock(); }
    return new FlushResult(attempted, acknowledged);
  }

  private static boolean deliver(Relay relay, byte[] body, String id, FlushLimits limits, long deadline) throws IOException {
    HttpURLConnection connection = null;
    ScheduledFuture<?> cutoff = null;
    try {
      connection = (HttpURLConnection) new URL(relay.url()).openConnection(Proxy.NO_PROXY);
      HttpURLConnection active = connection;
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) return false;
      cutoff = DEADLINES.schedule(active::disconnect, remaining, TimeUnit.NANOSECONDS);
      connection.setInstanceFollowRedirects(false); connection.setRequestMethod("POST");
      connection.setConnectTimeout(timeout(deadline)); connection.setReadTimeout(timeout(deadline));
      connection.setDoOutput(true); connection.setFixedLengthStreamingMode(body.length);
      connection.setRequestProperty("Content-Type", "application/json"); connection.setRequestProperty("Authorization", "Bearer " + relay.token());
      try (OutputStream out = connection.getOutputStream()) { out.write(body); }
      connection.setReadTimeout(timeout(deadline));
      if (connection.getResponseCode() != 200) return false;
      byte[] response;
      try (InputStream in = connection.getInputStream()) { response = readBounded(in, limits.maxResponseBytes(), deadline); }
      Object parsed = Json.parse(decode(response));
      return System.nanoTime() < deadline && parsed instanceof Map<?, ?> ack && Boolean.TRUE.equals(ack.get("accepted")) && id.equals(ack.get("event_id"));
    } finally {
      if (cutoff != null) cutoff.cancel(false);
      if (connection != null) connection.disconnect();
    }
  }
  private static int timeout(long deadline) throws IOException {
    long remaining = deadline - System.nanoTime();
    if (remaining <= 0) throw new IOException("relay flush deadline");
    return (int) Math.max(1, Math.min(200, TimeUnit.NANOSECONDS.toMillis(remaining)));
  }
  private static byte[] readBounded(InputStream in, int cap, long deadline) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(cap, 4096));
    byte[] buffer = new byte[Math.min(cap + 1, 4096)];
    while (true) {
      if (System.nanoTime() >= deadline) throw new IOException("relay flush deadline");
      int length = in.read(buffer, 0, Math.min(buffer.length, cap + 1 - out.size()));
      if (length < 0) return out.toByteArray();
      out.write(buffer, 0, length);
      if (out.size() > cap) throw new IOException("probe byte cap");
    }
  }
  private static String decode(byte[] bytes) throws CharacterCodingException {
    return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
  }
  private static String digest(String text) throws Exception { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))); }
  private static String esc(String text) {
    StringBuilder out = new StringBuilder(text.length());
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '"' || c == '\\') out.append('\\').append(c);
      else if (c < 0x20 || Character.isSurrogate(c)) {
        out.append("\\u");
        for (int shift = 12; shift >= 0; shift -= 4) out.append("0123456789abcdef".charAt((c >> shift) & 15));
      } else out.append(c);
    }
    return out.toString();
  }

  /** Strict bounded JSON reader for the local relay ACK; no substring or regex matching. */
  private static final class Json {
    private final String text; private int index;
    private Json(String text) { this.text = text; }
    static Object parse(String text) throws IOException {
      Json parser = new Json(text); Object value = parser.value(0); parser.space();
      if (parser.index != text.length()) throw new IOException("trailing JSON"); return value;
    }
    private void space() { while (index < text.length() && " \r\n\t".indexOf(text.charAt(index)) >= 0) index++; }
    private boolean take(char c) { space(); if (index < text.length() && text.charAt(index) == c) { index++; return true; } return false; }
    private void need(char c) throws IOException { if (!take(c)) throw new IOException("invalid JSON delimiter"); }
    private Object value(int depth) throws IOException {
      if (depth > 16) throw new IOException("JSON depth cap");
      space(); if (index >= text.length()) throw new IOException("incomplete JSON");
      char c = text.charAt(index);
      if (c == '"') return string();
      if (take('{')) {
        Map<String, Object> map = new HashMap<>(); if (take('}')) return map;
        do { space(); String key = string(); need(':'); Object entry = value(depth + 1);
          if (map.containsKey(key)) throw new IOException("duplicate JSON key"); map.put(key, entry);
        } while (take(',')); need('}'); return map;
      }
      if (take('[')) { List<Object> list = new ArrayList<>(); if (take(']')) return list; do { list.add(value(depth + 1)); } while (take(',')); need(']'); return list; }
      for (String literal : new String[]{"true", "false", "null"}) {
        if (text.startsWith(literal, index)) { index += literal.length(); return "true".equals(literal) ? Boolean.TRUE : "false".equals(literal) ? Boolean.FALSE : null; }
      }
      int start = index;
      if (index < text.length() && text.charAt(index) == '-') index++;
      if (index < text.length() && text.charAt(index) == '0') index++;
      else { int digits = index; while (index < text.length() && digit(text.charAt(index))) index++; if (digits == index) throw new IOException("invalid JSON value"); }
      if (index < text.length() && text.charAt(index) == '.') { index++; int digits = index; while (index < text.length() && digit(text.charAt(index))) index++; if (digits == index) throw new IOException("invalid JSON number"); }
      if (index < text.length() && (text.charAt(index) == 'e' || text.charAt(index) == 'E')) { index++; if (index < text.length() && (text.charAt(index) == '+' || text.charAt(index) == '-')) index++; int digits = index; while (index < text.length() && digit(text.charAt(index))) index++; if (digits == index) throw new IOException("invalid JSON exponent"); }
      return text.substring(start, index);
    }
    private static boolean digit(char c) { return c >= '0' && c <= '9'; }
    private String string() throws IOException {
      if (index >= text.length() || text.charAt(index++) != '"') throw new IOException("JSON string expected");
      StringBuilder out = new StringBuilder();
      while (index < text.length()) {
        char c = text.charAt(index++); if (c == '"') return out.toString();
        if (c < 0x20) throw new IOException("JSON control character");
        if (c != '\\') { out.append(c); continue; }
        if (index >= text.length()) throw new IOException("incomplete JSON escape");
        c = text.charAt(index++);
        switch (c) {
          case '"', '\\', '/' -> out.append(c);
          case 'b' -> out.append('\b'); case 'f' -> out.append('\f'); case 'n' -> out.append('\n'); case 'r' -> out.append('\r'); case 't' -> out.append('\t');
          case 'u' -> { if (index + 4 > text.length()) throw new IOException("incomplete JSON unicode"); int code = 0; for (int i = 0; i < 4; i++) { char h = text.charAt(index++); int hex = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1; if (hex < 0) throw new IOException("invalid JSON unicode"); code = (code << 4) | hex; } out.append((char) code); }
          default -> throw new IOException("invalid JSON escape");
        }
      }
      throw new IOException("unterminated JSON string");
    }
  }

  /** Stop management calls and application traffic before releasing this directory. */
  @Override public void close() throws IOException {
    closed = true;
    flusher.lock(); writer.lock();
    try { if (ownerLock.isValid()) ownerLock.release(); }
    finally { try { ownerChannel.close(); } finally { writer.unlock(); flusher.unlock(); } }
  }
  public static void premain(String args, Instrumentation instrumentation) {
    instrumentation.addTransformer(new ClassFileTransformer() { @Override public byte[] transform(Module module, ClassLoader loader, String name, Class<?> type, java.security.ProtectionDomain domain, byte[] bytes) { return null; } }, false);
    System.err.println("fbiwaf Java agent active: explicit hooks; no-op transformer; no transparent bytecode rewrite");
  }
}
