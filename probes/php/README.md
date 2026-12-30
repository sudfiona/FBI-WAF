# PHP probe

`fbiwaf_probe.php` is a PHP 8.1+ observation bootstrap with bounded local spool writes and explicit SQL, command, file-write, and unserialize entrypoints. Observation failures increment `stats()` counters and do not prevent the native `writeFile()` / `decode()` operation. Invalid constructor identities/caps and invalid relay configuration still throw; native business warnings, false results and exceptions remain native.

Business events only attempt local persistence. They never perform relay HTTP requests. Call `relay($url, $token)` explicitly from a managed integration point to transfer a bounded slice (8 events, 16 directory entries, 250ms total network budget); repeat the call to drain a backlog. There is no background worker or automatic shutdown drain. The loopback relay token stays in memory and HTTP headers, never in the event spool or diagnostics. Paths remain in events for attribution and must not contain secrets.

If cURL is unavailable, an explicit relay attempt increments `relay_failures` without network I/O; it does not report delivery or remove queued events. Validate this configuration failure with `php -n probes/php/tests/no_curl.php` (the test requires cURL to be disabled).

PHP `uopz` is optional. `installUopzHooks()` attempts observations of available `mysqli_query`, command, file-write, and unserialize functions; its return value reports registration, not compatibility or transparent blocking. Shared internal-I/O and hook-depth guards prevent recursive reporting and duplicate wrapper observations. This environment has PHP 8.4.27 with curl but no uopz: the callback registration substitute in the tests validates the guard mechanism only.

Run the standalone regressions with `FBIWAF_E2E_PHP` pointing to the PHP executable:

```powershell
.\probes\php\run-isolation-tests.ps1
```

See [PHP isolation evidence and integration limits](../../docs/probes/PHP-ISOLATION.md) and the existing [native relay integration test](../../docs/probes/NATIVE-E2E.md).
