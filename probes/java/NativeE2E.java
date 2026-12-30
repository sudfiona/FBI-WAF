import fbiwaf.FbiwafProbe;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;

/** Loopback integration fixture, not an application auto-instrumentation demo. */
public final class NativeE2E {
  public static void main(String[] args) throws Exception {
    FbiwafProbe probe = new FbiwafProbe("untrusted-site", "untrusted-probe", System.getenv("FBIWAF_TEST_SPOOL"), 67108864, 10000);
    if ("1".equals(System.getenv("FBIWAF_TEST_EMIT"))) {
      probe.writeFile(Path.of(System.getenv("FBIWAF_TEST_OUTPUT")), "native-fixture".getBytes(StandardCharsets.UTF_8));
    }
    probe.relayTo(System.getenv("FBIWAF_TEST_RELAY"), System.getenv("FBIWAF_TEST_TOKEN"));
  }
}
