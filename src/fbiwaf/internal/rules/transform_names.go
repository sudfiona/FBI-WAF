package rules

import (
	"fmt"
	"strings"
)

// validationError checks source declarations before a rule can join a chain.
// Validate every transform action, including those adjacent to t:none, so a
// misspelled decoder cannot silently become an identity transformation.
func (r *Rule) validationError() error {
	if err := r.Op.validationError(); err != nil {
		return err
	}
	for _, a := range r.Actions {
		if a.Name == "t" && !supportedTransform(strings.ToLower(a.Arg)) {
			return fmt.Errorf("unsupported transformation t:%s", a.Arg)
		}
	}
	if err := r.validateActionNames(); err != nil {
		return err
	}
	if err := r.validatePhaseActions(); err != nil {
		return err
	}
	if err := r.validateStatusActions(); err != nil {
		return err
	}
	return r.validateCtlActions()
}

// supportedTransform lists the nonempty names handled by Transform. Historical
// aliases and identity transforms retain their existing behavior; this check
// does not promise full ModSecurity semantics for every accepted spelling.
func supportedTransform(name string) bool {
	switch name {
	case "none", "lowercase", "uppercase", "length", "trim", "trimleft",
		"trimright", "compresswhitespace", "removewhitespace", "removenulls",
		"urlencode", "urldecode", "urldecodeuni", "base64decode",
		"base64decodeext", "base64encode", "hexdecode", "hexencode", "hextencode",
		"sqlhexdecode", "htmldecode", "htmlentitydecode", "cssdecode", "jsdecode",
		"escapeseqdecode", "cmdline", "normalizepath", "normalisepath",
		"normalizepathwin", "normalisepathwin", "normalisepathwin32",
		"removecomments", "removecommentschar", "sqllhexdecode",
		"parityeven7bit", "parityodd7bit", "replacecomments", "strip":
		return true
	}
	return false
}
