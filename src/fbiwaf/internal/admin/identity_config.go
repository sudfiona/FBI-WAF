package admin

import (
	"bytes"
	"encoding/json"
	"fmt"

	"fbiwaf/internal/config"
)

// Management account credentials/scopes are edited in the local configuration,
// not implicitly replaced by a browser's whole-config save. Missing fields retain
// them; explicit values must equal the current public or private representation.
func preserveIdentityConfig(doc map[string]json.RawMessage, cur *config.Config) error {
	public := redactConfig(cur)
	for _, section := range []struct {
		name            string
		value, redacted any
	}{
		{"accounts", cur.Accounts, public.Accounts},
		{"tenants", cur.Tenants, public.Tenants},
	} {
		actual, err := json.Marshal(section.value)
		if err != nil {
			return err
		}
		redacted, err := json.Marshal(section.redacted)
		if err != nil {
			return err
		}
		if submitted, ok := doc[section.name]; ok {
			var x any
			if err := json.Unmarshal(submitted, &x); err != nil {
				return err
			}
			normalized, _ := json.Marshal(x)
			var a, b any
			_ = json.Unmarshal(actual, &a)
			_ = json.Unmarshal(redacted, &b)
			aa, _ := json.Marshal(a)
			bb, _ := json.Marshal(b)
			if !bytes.Equal(normalized, aa) && !bytes.Equal(normalized, bb) {
				return fmt.Errorf("identity configuration requires an explicit local configuration reload")
			}
		}
		doc[section.name] = actual
	}
	return nil
}
