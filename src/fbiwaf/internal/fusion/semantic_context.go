package fusion

import "context"

// SemanticModeFromContext returns the effective scheduler mode, including
// resource degradation. Detectors must not re-read a newer site policy.
func SemanticModeFromContext(ctx context.Context) string { return reqPolicyMode(ctx) }
