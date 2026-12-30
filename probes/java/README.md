# Java probe

Build with JDK 17:

```text
javac -d build probes/java/FbiwafProbe.java
jar --create --file build/fbiwaf-probe.jar --manifest MANIFEST.MF -C build fbiwaf
```

`MANIFEST.MF` must contain `Premain-Class: fbiwaf.FbiwafProbe`. The standard `-javaagent` entrypoint registers a **no-op** `Instrumentation` transformer. This source only supplies explicit `jdbc`, `command`, `fileWrite`, and `deserialize` integration methods; it does not inject bytecode or transparently hook frameworks.

Business wrappers `jdbc(sql, operation)`, `writeFile(path, data)`, and `deserialize(data, operation)` isolate probe exceptions and preserve business results/exceptions. Hooks persist locally without network I/O. `relayTo` performs one bounded flush for compatibility; run `flushPending()` from a separate management scheduler for subsequent delivery. Each spool directory allows only one live probe owner and must be private. Use try-with-resources to release ownership.

Run the real Windows/JDK17 isolation fixture from the repository root:

```powershell
pwsh -File probes/java/run-isolation.ps1 -JdkHome 'D:\DevTools\jdk\jdk-17.0.12+7'
```

The fixture requires Windows ACL support and uses only a temporary private directory and a loopback HTTP server. It records a transcript and a control-character JSON event under `evidence/`. See [Java isolation contract](../../docs/probes/JAVA-ISOLATION.md) for budgets, retry semantics, fsync/rename boundaries, and operational limitations.
