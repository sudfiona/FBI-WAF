# Cluster node registration (experimental transport)

This feature provides authenticated node liveness reporting and a partial status
view. Set `cluster.enabled` on controller instances and `cluster.publisher_enabled`
on edge nodes; they are independent roles. It does not configure load balancing, replicate request state, or remotely
drain a node. Enabling the listener does not constitute production HA.

The transport is a dedicated HTTPS management endpoint:

`POST /internal/cluster/v1/heartbeat`

It requires a verified client certificate. Exactly one canonical URI SAN is
accepted: `spiffe://fbiwaf/cluster/{cluster_id}/node/{node_id}`. The exact URI
must appear in `cluster.allowed_node_ids`, and the path identity is taken only
from the verified certificate. Request fields are bounded to measured QPS,
P95 latency and latency sample count; client timestamps and node IDs are not
accepted. The controller sets `last_seen` from its own clock.

Configuration is opt-in and uses a separate CA, certificate and listener from
the site-scoped gRPC probe transport:

```json
"cluster": {
  "enabled": true,
  "listen": "127.0.0.1:9444",
  "cert_file": "cluster-server.crt",
  "key_file": "cluster-server.key",
  "client_ca_file": "cluster-nodes-ca.crt",
  "id": "prod-a",
  "allowed_node_ids": [
    "spiffe://fbiwaf/cluster/prod-a/node/waf-1",
    "spiffe://fbiwaf/cluster/prod-a/node/waf-2",
    "spiffe://fbiwaf/cluster/prod-a/node/waf-3"
  ],
  "endpoint": "controller.example.test:9444",
  "server_name": "controller.example.test",
  "node_id": "waf-1",
  "node_cert_file": "waf-1-client.crt",
  "node_key_file": "waf-1-client.key",
  "server_ca_file": "controller-ca.crt",
  "max_nodes": 64,
  "ttl_seconds": 30
}
```

Cluster transport and publisher settings are startup-scoped. The listener,
certificate material, allowlist, registry TTL and publisher endpoint are captured
when the process starts; changing any `cluster` field through reload is rejected
and requires a full process restart. This includes changing `enabled` from true
to false (or the reverse), even when the new configuration is otherwise valid.
The admin node view and heartbeat handler share the single registry created at
startup, so a successful heartbeat is immediately visible to `/api/v1/nodes`.

Optional node-side outbound heartbeat settings are separate and require
`cluster.publisher_enabled:true`: `endpoint`,
`server_name`, `node_id`, `node_cert_file`, `node_key_file` and `server_ca_file`.
They are independent from the listener's server certificate/key and client CA.
The outbound certificate URI must exactly equal the allowlisted node identity.
`endpoint` names the controller host and port, while `server_name` must match
the controller certificate SAN.

Publishers send an immediate heartbeat and then repeat at approximately one
third of `ttl_seconds`; each request is bounded by the same one-third TTL
window, capped at 8 seconds. Keep controller and edge TTL settings aligned so
their offline classification agrees. For example, a 30-second TTL uses a
10-second cadence and an 8-second request budget; a 1-second TTL uses a
roughly 333-ms cadence and budget.

The registry is in-memory and bounded by `max_nodes`. The allowlist is also
bounded at startup. Expired entries become `offline`; stale measurements are
cleared. Metrics are computed from the node's local audit ring using only
`kind=request` records; P95 uses only `LatencyAvailable` observations. Empty
windows and unavailable collectors remain null. `/api/v1/nodes` marks the
remote portion `partial:true`; unseen allowlisted nodes are not invented.
Remote drain remains unsupported and returns no success acknowledgement.

The current integration tests use three local TLS clients and do not demonstrate
three production WAF instances, high availability, shared state, failure-domain
behavior, or the specification's 10-second cluster acceptance target.
