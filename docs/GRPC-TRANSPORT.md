# gRPC transport implementation

The optional listener uses real generated Protobuf messages and grpc-go HTTP/2, with TLS and mandatory client certificate verification. Existing installs do not listen on a new port unless `FBIWAF_GRPC_LISTEN` is set.

## Enable the listener

Set these environment variables before starting the existing executable:

| Variable | Meaning |
| --- | --- |
| `FBIWAF_GRPC_LISTEN` | TCP listen address |
| `FBIWAF_GRPC_CERT` | PEM server certificate chain |
| `FBIWAF_GRPC_KEY` | PEM server private key |
| `FBIWAF_GRPC_CLIENT_CA` | PEM client CA bundle |
| `FBIWAF_GRPC_SPIFFE_IDS` | Comma/space separated exact URI identities or a path prefix ending in `/*` |

Relative certificate paths resolve against the main configuration directory. Each client leaf certificate must contain exactly one canonical URI SAN of the form `spiffe://fbiwaf/site/{site_id}/probe/{probe_id}`. Site and probe IDs allow ASCII letters, digits, dots, underscores and hyphens; the first character is alphanumeric. The payload probe_id is the final path component, not the complete URI. All RPCs enforce the allowlist; request site_id and policy watch are scoped to the certificate site. Unregistered probes are rejected by the fusion event ingress.

The listener registers seven services and eight RPC methods from the proto, plus standard gRPC reflection for authenticated service discovery. RASP/HIPS calls are single event requests; event_id and occurred_at are additive fields for reliable retries, and ReportAck returns event_id. The transport uses the existing core event ingress, including idempotency and per-site sampling.

HTTPContext includes additive `body_truncated` at field 17. Producers must set it when raw_body is a prefix. The RPC adapter preserves this marker so incomplete request samples cannot become exact feedback allow rules.

## Policy snapshots

GetSitePolicy and WatchPolicyChange return actual site-aware policy snapshots with site_id and version. GetSitePolicy requires a nonempty site_id matching the certificate site. WatchPolicyReq adds optional site_id at field 2 while keeping node_id at field 1. An explicit site_id must match the certificate; an omitted site_id preserves legacy behavior by selecting the certificate site. node_id is informational and grants no authority. Each stream returns exactly one site's snapshots, including when the allowlist authorizes certificates from multiple sites.

The watch polls an atomic effective-policy publication every 100 ms and sends unchanged snapshots every 30 seconds as liveness heartbeats. Publication includes the gateway's Mode, AuditOnly, mirror-mode and global/site IP whitelist overlays. A content change receives a new ordered publication revision from the same Center sequence as local policy updates; publication records and base policy records are stored separately in the same durable snapshot. The local base policy is not overwritten with its overlays. Unchanged content retains its publication revision across restart. Both unary reads and watches use the same policy/revision pair; a storage error returns Unavailable without serving an uncommitted payload. Configure `policy_state_dir` for restart durability; an empty directory setting retains in-memory lifecycle limits.

SitePolicySnapshot adds repeated `parameter_whitelist` at field 21, with path, method and a parameter-value map. Both conversion directions deep-copy these values. New clients preserve parameter features in the remote last-good cache; older protobuf clients ignore this additive field and must be upgraded before relying on parameter whitelist behavior.

FollowSitePolicies(ctx, client, center, nodeID, siteID) is the explicit-site client consumer. FollowPolicies retains its original signature and selects the certificate site. Both validate snapshot site identity before Center.SetRemotePolicy; the legacy consumer pins the first site across reconnects. They cancel discarded streams, retry transport interruptions after one second, and return permanent PermissionDenied, Unauthenticated, InvalidArgument and Unimplemented statuses. Same-revision changed content and revision downgrade remain rejected. Cancellation returns the context error.

## Enable an outbound policy subscription

Add a `policy_sync` object to the main JSON configuration. It is disabled by default, independent of whether this process hosts a gRPC listener. The configured site must exist locally, and the client certificate must identify that same site with one canonical SPIFFE URI.

```json
{
  "policy_sync": {
    "enabled": true,
    "endpoint": "controller.internal:50051",
    "site_id": "site-a",
    "node_id": "edge-a",
    "client_cert_file": "tls/edge.crt",
    "client_key_file": "tls/edge.key",
    "ca_file": "tls/controller-ca.crt",
    "server_name": "controller.internal"
  }
}
```

Merge this object into an existing valid configuration. Relative file paths resolve from the main configuration directory. `endpoint` is host:port, without a URL scheme; `server_name` is required and used for TLS server certificate verification. No insecure TLS fallback is provided. The controller must allowlist the client SPIFFE identity.

Structural configuration errors are rejected by config validation. Startup loads certificate material and connects in a background worker, so unavailable controllers and TLS file errors do not block business startup or discard local/last-good policies. Connection failures and terminal subscription errors are reported through the process log and audit logger. Transient transport failures reconnect; a local certificate file error or permanent RPC rejection stops the worker until restart. The expected-remote state is registered before loading TLS material or connecting, preserving local policy while starting the ten-minute grace period even if no snapshot ever arrives. After more than ten minutes without synchronization, the existing policy_stale logic changes detections to observe-only. Registration is idempotent and cannot extend the grace period or refresh the last successful synchronization; the first successful snapshot restores freshness. Shutdown cancels the stream, closes the connection and joins its workers before runtime/audit shutdown. These settings and certificates are read at startup: changing them requires restart; SIGHUP does not reconfigure the subscription.

Local controller policy versions are durable when the main configuration explicitly sets `policy_state_dir` to a private directory. For example, use `"policy_state_dir": "/var/lib/fbiwaf/controller-policy"` on Linux or an absolute dedicated data directory on Windows. Configure this before first serving policies; the empty default keeps the historical in-memory behavior. The directory is startup-only, must differ from `feedback_dir`, and cannot be enabled alongside outbound `policy_sync`. Library users call `Center.EnablePolicyStore(dir)` before `SetPolicy` and must check its error; the executable checks initialization and refuses startup on corrupt/unreadable state.

The store saves the complete local policy map, per-site revisions and one monotonically increasing uint64 sequence. Reloading unchanged policies retains their revisions. A changed multi-site configuration commits one complete snapshot before publishing any site changes. Rollback uses a new higher revision. Writes use a same-directory private temporary file, file sync and atomic rename to a new sequence-named file; Linux/Unix also sync the directory. Disk IO holds a dedicated policy lock and does not hold the detection/read lock. Two snapshots are retained; the preceding snapshot is diagnostic history, never a recovery fallback. Reads reject files over 8 MiB, maps over 4,096 sites, directories over 128 entries, unknown JSON fields, invalid policies/revisions and SHA-256 mismatches. The highest sequence must validate, or recovery fails. A running writer detects missing/regressed/externally changed state before another commit. SHA-256 detects accidental corruption; it is not an authenticity boundary against a writer with filesystem access.

Configuration and policy snapshots are two files, with compensation rather than a cross-file atomic transaction. Management saves the validated config, then attempts the checked runtime policy commit. A policy failure keeps the previous runtime configuration and restores the old config file; the endpoint returns an error (503 on the full-config endpoint and v1 mutation path). A failed config save never submits policies. A rename followed by directory-sync failure is explicitly reported as already committed; runtime reload attempts to restore prior policy content at a higher revision. If compensation also fails, the operation reports failure and logs diagnostics; operators must repair storage and retry/restart. A crash between the config save and policy commit can leave the newer config on disk: restart loads that config and commits its contents at a higher durable revision.

The same controller must retain this directory across restart and backups. One process owns one directory; multi-writer controllers, shared/network filesystems and HA leader election are unsupported. The implementation does not use a new epoch to bypass consumer rollback checks. Removing every snapshot or restoring an old complete backup cannot be detected across restart using only this local store, so these actions require coordinated recovery with consumers; do not delete state to clear an error. Existing consumers that already saw higher in-memory revisions require a planned migration: enabling an empty directory cannot reconstruct their high-water marks. Windows syncs file contents and uses a unique rename destination but does not promise directory durability under sudden power loss. Cluster enrollment and applied-version reporting remain architecture work.

## Regenerate bindings

The locally downloaded protoc version was 28.3, protoc-gen-go 1.35.2, and protoc-gen-go-grpc 1.5.1. The runtime uses grpc-go 1.86.0 and protobuf-go 1.36.12 with the repository toolchain Go 1.27.5 (`go.mod` directive 1.26.0). Rebuild and test with Go 1.27.5; the module directive is not a substitute for the pinned security-patched toolchain.

Run from the Go module directory after placing protoc/plugins on PATH:

```powershell
protoc --proto_path=api --go_out=. --go_opt=module=fbiwaf --go-grpc_out=. --go-grpc_opt=module=fbiwaf api/waf_internal.proto
```

## Verification evidence

The commands below are a historical verification record from 2026-12-17. New release candidates must be revalidated with the repository-pinned Go 1.27.5 toolchain and current dependencies; do not treat this record as evidence for a later source revision.

```powershell
go test ./internal/rpc ./internal/pb ./internal/site ./internal/config ./cmd/fbiwaf -count=1 -timeout=60s
go vet ./internal/rpc ./internal/pb ./internal/config ./cmd/fbiwaf
```

Result (2026-12-17): rpc, site and cmd/fbiwaf passed; generated pb package compiled; vet passed. The TLS listener tests generate a CA and two site certificate identities locally, discover services via standard reflection, read site snapshots, receive changed revisions through watch, validate bad inputs and cancellation, verify event ACK identity, and reject cross-site policy/event requests. Both explicit-site and legacy watches are exercised for both certificates, with misleading node_id values proving that node_id cannot expand scope. A live listener stop/restart test proves FollowSitePolicies reconnects and applies the changed policy without mutating the other site's cache. A separate consumer test injects an out-of-scope snapshot and verifies rejection before cache mutation and cancellation of the discarded stream.

`TestMTLSEffectivePolicyPublicationConcurrentAndRestart` changes Mode, AuditOnly, global/site IP whitelists and mirror mode without changing the base-policy revision, receives each changed publication through real mTLS watch, and compares it to gateway effective policy. Four concurrent real mTLS readers run during config/base-policy updates and verify every revision maps to one wire payload. The test verifies parameter feature transport, stable publication after Runtime restart against retained storage, higher revision after a subsequent effective change, acceptance by an existing consumer, and rejection of an older snapshot.

Bindings were regenerated with the existing repository-local protoc/plugins. On Windows, the plugin paths were supplied relative to the Go module directory because the absolute Unicode path failed plugin process lookup.

The executable startup integration test hosts a real mTLS policy controller and starts the existing transport lifecycle entry point with only outbound synchronization enabled. It observes remote policy application, exercises idempotent stop, rejects a mismatched local certificate site, and verifies prompt cleanup with an unavailable endpoint and missing certificate. Dedicated configuration tests cover invalid endpoints, missing identity/TLS fields, unknown local sites and the disabled default.

Evidence → finding → path: successful generated client/server wire calls prove the transport is interoperable gRPC; policy version changes are observable on the real core; optional startup lives in cmd/fbiwaf/grpc.go, adapters in internal/rpc, message bindings in internal/pb, and the source contract in api/waf_internal.proto.

## Remaining limitations

The spec does not define heartbeat/batch RPCs. Probe registry heartbeat currently uses the existing management channel. The gRPC listener does not implement a new heartbeat or batch RPC. A process can configure one outbound site subscription. Certificate renewal/reload, revoked-certificate handling beyond CA trust and SPIFFE allowlists, multi-controller revision coordination, and fleet enrollment remain outside this implementation. Persistence tests construct a fresh Center and Runtime against the retained state directory and prove monotonic continuation accepted by an existing remote consumer. They also cover highest-snapshot corruption, bounded input, write failure with no partial batch publication, nonblocking policy reads during disk IO, checked runtime reload failure, config-save failure and management compensation/HTTP failure. These are restart and fault-injection tests; they are not power-cut or multi-host HA tests.
