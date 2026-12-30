import fbiwaf.FbiwafProbe;
import fbiwaf.FbiwafProbe.FlushLimits;
import fbiwaf.FbiwafProbe.FlushResult;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.regex.*;

/** Real JDK17 loopback fixture; no database, external network or application hooks. */
public final class IsolationTest {
  private static final String TOKEN = "local-isolation-fixture-token-123456789";
  private static final FlushLimits FAST = new FlushLimits(2, 700, 32768, 2048, 32);
  private static int checks;
  private static void check(boolean value, String label) {
    if (!value) throw new AssertionError(label);
    checks++; System.out.println("PASS " + label);
  }
  private static FbiwafProbe probe(Path path, long bytes, int count) throws IOException {
    return new FbiwafProbe("isolation-site", "isolation-probe", path.toString(), bytes, count);
  }
  private static List<Path> events(Path path) throws IOException {
    try (var files = Files.list(path)) { return files.filter(p -> p.toString().endsWith(".json")).toList(); }
  }
  private static String id(String json) {
    Matcher match = Pattern.compile("\"event_id\":\"(evt_[a-f0-9]{32})\"").matcher(json);
    if (!match.find()) throw new AssertionError("fixture event id absent"); return match.group(1);
  }
  private static String ack(String id) { return "{\"accepted\":true,\"event_id\":\"" + id + "\"}"; }
  private static final class Relay implements AutoCloseable {
    final HttpServer server;
    final AtomicInteger requests = new AtomicInteger();
    final AtomicReference<String> mode = new AtomicReference<>("failure");
    final ExecutorService executor = Executors.newCachedThreadPool(task -> { Thread t = new Thread(task); t.setDaemon(true); return t; });
    Relay() throws IOException {
      server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.setExecutor(executor);
      server.createContext("/event", exchange -> {
        try {
          requests.incrementAndGet();
          String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
          String eventID = id(body), selected = mode.get();
          int status = "failure".equals(selected) ? 503 : 200;
          String response = switch (selected) {
            case "nested" -> "{\"data\":" + ack(eventID) + "}";
            case "quoted" -> "{\"message\":\"\\\"accepted\\\":true\",\"event_id\":\"" + eventID + "\"}";
            case "wrong-id" -> ack("evt_00000000000000000000000000000000");
            case "string-true" -> "{\"accepted\":\"true\",\"event_id\":\"" + eventID + "\"}";
            case "duplicate" -> "{\"accepted\":false,\"accepted\":true,\"event_id\":\"" + eventID + "\"}";
            case "trailing" -> ack(eventID) + "junk";
            case "invalid" -> "{\"accepted\":true,\"event_id\":\"" + eventID + "\",\"x\":01}";
            case "large" -> ack(eventID).replace("}", ",\"padding\":\"" + "x".repeat(5000) + "\"}");
            default -> ack(eventID);
          };
          byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(status, bytes.length);
          if ("slow".equals(selected)) {
            for (byte b : bytes) { exchange.getResponseBody().write(b); exchange.getResponseBody().flush(); try { Thread.sleep(50); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); break; } }
          } else exchange.getResponseBody().write(bytes);
        } catch (IOException ignored) { /* Expected when the bounded client disconnects. */ }
        finally { exchange.close(); }
      });
      server.start();
    }
    String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }
    @Override public void close() { server.stop(0); executor.shutdownNow(); }
  }

  public static void main(String[] args) throws Exception {
    Path root = Files.createTempDirectory("fbiwaf-java-isolation-").toAbsolutePath();
    System.out.println("JDK " + System.getProperty("java.version") + " root=" + root);
    try {
      Path capacity = root.resolve("capacity");
      try (FbiwafProbe p = probe(capacity, 1024, 1)) {
        p.jdbc("select 1");
        AtomicInteger calls = new AtomicInteger();
        check(p.jdbc("select 2", () -> { calls.incrementAndGet(); return "business-ok"; }).equals("business-ok") && calls.get() == 1, "capacity failure preserves JDBC execution and return");
        check(p.deserialize(new byte[]{1}, () -> 42) == 42, "capacity failure preserves deserialize execution");
        Path output = root.resolve("business-output.txt"); p.writeFile(output, new byte[]{65});
        check(Files.readAllBytes(output)[0] == 65, "capacity failure preserves actual file write");
        Exception sentinel = new Exception("business sentinel");
        try { p.jdbc("select 3", () -> { throw sentinel; }); throw new AssertionError("exception swallowed"); }
        catch (Exception got) { check(got == sentinel, "JDBC business exception identity preserved"); }
        try { p.deserialize(new byte[]{1}, () -> { throw sentinel; }); throw new AssertionError("exception swallowed"); }
        catch (Exception got) { check(got == sentinel, "deserialize business exception identity preserved"); }
        AssertionError businessError = new AssertionError("business error");
        try { p.jdbc("select 4", () -> { throw businessError; }); throw new AssertionError("error swallowed"); }
        catch (AssertionError got) { check(got == businessError, "business Error identity preserved"); }
        try { p.writeFile(root.resolve("absent").resolve("out"), new byte[]{1}); throw new AssertionError("file error swallowed"); }
        catch (NoSuchFileException expected) { check(true, "file business IOException preserved"); }
        check(events(capacity).size() == 1, "spool capacity does not evict pending event");
        check(p.jdbc(null, () -> "null-sql-business").equals("null-sql-business") && p.deserialize(new byte[65537], () -> 99) == 99, "invalid or oversized observation preserves business execution");
      }
      Path io = root.resolve("io");
      try (FbiwafProbe p = probe(io, 32768, 10)) {
        AclFileAttributeView acl = Files.getFileAttributeView(io, AclFileAttributeView.class);
        if (acl == null) throw new AssertionError("this Windows I/O fixture requires ACL support");
        List<AclEntry> original = acl.getAcl(); List<AclEntry> denied = new ArrayList<>(original);
        denied.add(0, AclEntry.newBuilder().setType(AclEntryType.DENY).setPrincipal(Files.getOwner(io)).setPermissions(AclEntryPermission.LIST_DIRECTORY).build());
        try {
          acl.setAcl(denied);
          try { p.jdbc("select strict"); throw new AssertionError("fixture did not deny spool I/O"); }
          catch (AccessDeniedException expected) { check(true, "fixture produces actual filesystem AccessDeniedException"); }
          check(p.jdbc("select 1", () -> 7) == 7, "real spool I/O failure preserves business call");
          Path output = root.resolve("io-business-output"); p.writeFile(output, new byte[]{66});
          check(Files.readAllBytes(output)[0] == 66, "real spool I/O failure preserves file write");
        } finally { acl.setAcl(original); }
      }
      Path ownership = root.resolve("ownership");
      try (FbiwafProbe p = probe(ownership, 32768, 10)) {
        try (FbiwafProbe second = probe(ownership, 32768, 10)) { throw new AssertionError("second writer allowed"); }
        catch (IOException expected) { check(true, "same-directory concurrent writer rejected"); }
        Path foreign = ownership.resolve("foreign.tmp"); Files.writeString(foreign, "active-or-orphan");
        p.jdbc("select 1");
        check(Files.readString(foreign).equals("active-or-orphan"), "persist never deletes foreign temporary files");
        try (var files = Files.list(ownership)) { check(events(ownership).size() == 1 && files.filter(f -> f.toString().endsWith(".tmp")).count() == 1, "successful atomic publish leaves only foreign temp"); }
      }
      try (FbiwafProbe reopened = probe(ownership, 32768, 10)) { check(true, "close releases exclusive directory lock"); }
      Path byteCap = root.resolve("byte-cap");
      try (FbiwafProbe p = probe(byteCap, 1024, 100)) {
        p.jdbc("select 1");
        p.writeFile(root.resolve("b".repeat(190)), new byte[]{1});
        p.writeFile(root.resolve("c".repeat(190)), new byte[]{1});
        check(Files.exists(root.resolve("c".repeat(190))) && events(byteCap).size() == 2 && events(byteCap).stream().mapToLong(f -> { try { return Files.size(f); } catch (IOException e) { throw new UncheckedIOException(e); } }).sum() <= 1024, "spool byte cap preserves file business operation");
      }
      Path controls = root.resolve("controls");
      try (FbiwafProbe p = probe(controls, 32768, 10)) {
        StringBuilder path = new StringBuilder("C:\\quoted\"/"); for (int i = 0; i < 32; i++) path.append((char) i); path.append("中文😀");
        p.event("file\nwrite", 2, "", path.toString());
        String json = Files.readString(events(controls).get(0));
        check(json.chars().noneMatch(c -> c < 32), "all JSON controls escaped in hook and path");
        check(json.contains("\\u0000") && json.contains("\\u000a") && json.contains("\\ud83d\\ude00"), "JSON control and surrogate escape coverage");
        if (args.length > 0) Files.writeString(Path.of(args[0]), json, StandardCharsets.UTF_8);
      }
      Path relayPath = root.resolve("relay");
      try (Relay relay = new Relay(); FbiwafProbe p = probe(relayPath, 1048576, 100)) {
        p.relayTo(relay.url(), TOKEN);
        for (int i = 0; i < 12; i++) p.jdbc("select " + i);
        check(relay.requests.get() == 0, "business hook performs no relay network request");
        FlushResult failed = p.flushPending(FAST);
        check(failed.attempted() == 1 && failed.acknowledged() == 0 && events(relayPath).size() == 12, "relay failure retains entire queue and stops retry batch");
        for (String mode : List.of("nested", "quoted", "wrong-id", "string-true", "duplicate", "trailing", "invalid", "large")) {
          relay.mode.set(mode); int before = relay.requests.get(); p.flushPending(FAST);
          check(events(relayPath).size() == 12 && relay.requests.get() == before + 1, "bad ACK retains queue: " + mode);
        }
        relay.mode.set("success"); int before = relay.requests.get();
        FlushResult bounded = p.flushPending(FAST);
        check(bounded.attempted() == 2 && bounded.acknowledged() == 2 && relay.requests.get() == before + 2 && events(relayPath).size() == 10, "flush event budget bounds successful retry batch");
        relay.mode.set("slow"); long started = System.nanoTime();
        FlushResult slow = p.flushPending(new FlushLimits(8, 350, 32768, 2048, 32));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        check(elapsed < 1200 && slow.acknowledged() == 0 && events(relayPath).size() == 10, "slow trickle response obeys deadline; elapsed_ms=" + elapsed);
        relay.mode.set("success");
        for (int i = 0; i < 12 && !events(relayPath).isEmpty(); i++) p.flushPending(FAST);
        check(events(relayPath).isEmpty(), "exact ACK allows explicit retry to drain queue");
        for (int i = 0; i < 12; i++) p.jdbc("select budget " + i);
        before = relay.requests.get();
        p.flushPending(new FlushLimits(32, 700, 32768, 2048, 3));
        check(relay.requests.get() - before <= 3 && events(relayPath).size() >= 9, "directory scan budget bounds queue traversal");
        for (int i = 0; i < 12 && !events(relayPath).isEmpty(); i++) p.flushPending(FAST);
        check(events(relayPath).isEmpty(), "scan-budget remainder drains within bounded fixture retries");
        String oversizedID = "evt_" + "f".repeat(32); Files.writeString(relayPath.resolve(oversizedID + ".json"), " ".repeat(32769));
        before = relay.requests.get(); p.flushPending(FAST);
        check(relay.requests.get() == before && events(relayPath).size() == 1, "oversized spool file retained without reading or sending");
      }
      System.out.println("RESULT checks=" + checks + " failed=0");
    } finally {
      // root is the exact directory just returned by createTempDirectory, never a caller path.
      try (var paths = Files.walk(root)) { for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path); }
    }
  }
}
