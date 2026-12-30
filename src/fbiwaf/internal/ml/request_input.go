package ml

import (
	"sort"
	"strings"
)

// RequestInput is the shared byte representation for request-model training,
// evaluation and inference. It preserves the deployed runtime format: URI,
// newline, body, then newline-prefixed argument values in sorted key order.
// Values (including aggregated repeats) retain their supplied byte order.
// Callers own privacy redaction and argument collection; this function neither
// normalizes nor truncates input. Model.Predict enforces each mode's byte cap.
func RequestInput(uri string, args map[string]string, body []byte) string {
	var b strings.Builder
	b.WriteString(uri)
	b.WriteByte('\n')
	b.Write(body)
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteByte('\n')
		b.WriteString(args[k])
	}
	return b.String()
}
