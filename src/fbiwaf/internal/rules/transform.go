package rules

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"strconv"
	"strings"
)

// Transform applies one mutation to a value. Unknown names return the value.
func Transform(name, v string) string {
	switch name {
	case "none", "":
		return v
	case "lowercase":
		return ruleCase(v, false)
	case "uppercase":
		return ruleCase(v, true)
	case "length":
		return strconv.Itoa(len(v))
	// Trimming uses the fixed C-locale ASCII whitespace set. Unicode spaces,
	// NUL and arbitrary high bytes are detection data, not separators.
	case "trim":
		return strings.Trim(v, " \t\n\v\f\r")
	case "trimleft":
		return strings.TrimLeft(v, " \t\n\v\f\r")
	case "trimright":
		return strings.TrimRight(v, " \t\n\v\f\r")
	case "compresswhitespace":
		return normalizeRuleWhitespace(v, false)
	case "removewhitespace":
		return normalizeRuleWhitespace(v, true)
	case "removenulls":
		return strings.ReplaceAll(v, "\x00", "")
	case "urlencode":
		return url.QueryEscape(v)
	case "urldecode":
		return decodeRuleURL(v, false)
	case "urldecodeuni":
		return decodeRuleURL(v, true)
	case "base64decode":
		if b, err := base64.StdEncoding.DecodeString(pad64(v)); err == nil {
			return string(b)
		}
		return v
	case "base64decodeext":
		return decodeBase64Extended(v)
	case "base64encode":
		return base64.StdEncoding.EncodeToString([]byte(v))
	case "hexdecode":
		return decodeRuleHex(v)
	case "hexencode", "hextencode":
		return hexEncode(v)
	case "sqlhexdecode":
		return sqlHexDecode(v)
	case "htmldecode":
		return html.UnescapeString(v)
	case "htmlentitydecode":
		return decodeHTMLEntities(v)
	case "cssdecode":
		return decodeRuleCSS(v)
	case "jsdecode":
		return jsDecode(v)
	case "escapeseqdecode":
		return decodeRuleEscapes(v, false)
	case "cmdline":
		return cmdLineNormalize(v)
	case "normalizepath", "normalisepath":
		return normalizeURLPath(v, false)
	case "normalizepathwin", "normalisepathwin", "normalisepathwin32":
		return normalizeURLPath(v, true)
	case "removecomments":
		return stripComments(v)
	case "removecommentschar":
		return strings.NewReplacer("/*", "", "*/", "", "--", "", "#", "").Replace(v)
	case "sqllhexdecode":
		return hexDecode(v)
	case "parityeven7bit":
		return ruleParity(v, true)
	case "parityodd7bit":
		return ruleParity(v, false)
	case "replacecomments":
		return stripComments(v)
	case "strip":
		return v
	}
	return v
}

// ruleCase changes ASCII letters only. Detection values are byte strings:
// Unicode case mapping would rewrite high bytes and replace invalid UTF-8.
func ruleCase(v string, upper bool) string {
	lo, hi, mask := byte('A'), byte('Z'), byte(0x20)
	if upper {
		lo, hi = 'a', 'z'
	}
	for i := 0; i < len(v); i++ {
		if v[i] < lo || v[i] > hi {
			continue
		}
		out := []byte(v)
		for j := i; j < len(out); j++ {
			if out[j] >= lo && out[j] <= hi {
				out[j] ^= mask
			}
		}
		return string(out)
	}
	return v
}

func pad64(s string) string {
	if m := len(s) % 4; m != 0 {
		return s + strings.Repeat("=", 4-m)
	}
	return s
}

// hexDecode preserves the historical sqllhexdecode typo's pair validation.
// Standard hexdecode uses decodeRuleHex, which also transforms invalid pairs.
func hexDecode(s string) string {
	var b strings.Builder
	for i := 0; i+1 < len(s); i += 2 {
		v, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			b.WriteString(s[i : i+2])
			continue
		}
		b.WriteByte(byte(v))
	}
	return b.String()
}

func hexEncode(s string) string {
	return hex.EncodeToString([]byte(s))
}

func jsDecode(s string) string {
	return decodeRuleEscapes(s, true)
}

func cmdLineNormalize(v string) string {
	rep := strings.NewReplacer(
		"${ifs}", " ",
		"$ifs", " ",
		"${IFS}", " ",
		"$IFS", " ",
		`"`, "",
		`'`, "",
		"^", "",
		"\\", "",
		"${@}", " ",
		"$@", " ",
		"%09", " ",
		"%20", " ",
		"%0a", " ",
		"%0d", " ",
		"+", " ",
	)
	return strings.Join(strings.Fields(rep.Replace(v)), " ")
}

func stripComments(v string) string {
	var b strings.Builder
	i := 0
	for i < len(v) {
		if i+1 < len(v) && v[i] == '/' && v[i+1] == '*' {
			end := strings.Index(v[i+2:], "*/")
			if end < 0 {
				break
			}
			i += end + 4
			b.WriteByte(' ')
			continue
		}
		if i+1 < len(v) && v[i] == '-' && v[i+1] == '-' {
			end := strings.IndexByte(v[i:], '\n')
			if end < 0 {
				break
			}
			i += end
			continue
		}
		b.WriteByte(v[i])
		i++
	}
	return b.String()
}

// ApplyTransforms runs the chain over v.
func ApplyTransforms(names []string, v string) string {
	for _, n := range names {
		v = Transform(n, v)
	}
	return v
}
