package rules

import (
	"fmt"
	"strings"
)

// byteRange is compiled once and never mutated after publication.
type byteRange [256]bool

func byteRangeTrim(s string) string { return strings.Trim(s, " \t\r\n\v\f") }

func compileByteRange(arg string) (*byteRange, error) {
	table := new(byteRange)
	endpoint := func(s string) (int, error) {
		s = byteRangeTrim(s)
		if s == "" {
			return 0, fmt.Errorf("empty endpoint")
		}
		n := 0
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0, fmt.Errorf("expected decimal byte")
			}
			n = n*10 + int(s[i]-'0')
			if n > 255 {
				return 0, fmt.Errorf("byte exceeds 255")
			}
		}
		return n, nil
	}
	for _, item := range strings.Split(arg, ",") {
		parts := strings.Split(item, "-")
		if len(parts) > 2 {
			return nil, fmt.Errorf("too many range separators")
		}
		lo, err := endpoint(parts[0])
		if err != nil {
			return nil, err
		}
		hi := lo
		if len(parts) == 2 {
			hi, err = endpoint(parts[1])
			if err != nil {
				return nil, err
			}
		}
		if lo > hi {
			return nil, fmt.Errorf("descending byte range")
		}
		for n := lo; n <= hi; n++ {
			table[n] = true
		}
	}
	return table, nil
}

// Parse this operator before generic unquote/TrimSpace can erase invalid bytes.
func parseByteRangeOp(raw string) (OpSpec, bool) {
	raw = byteRangeTrim(raw)
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
		raw = raw[1 : len(raw)-1]
	}
	op := OpSpec{}
	if strings.HasPrefix(raw, "!") {
		op.Negate = true
		raw = raw[1:]
	}
	if !strings.HasPrefix(raw, "@") {
		return OpSpec{}, false
	}
	end := strings.IndexAny(raw, " \t\r\n\v\f")
	if end < 0 {
		end = len(raw)
	}
	if !strings.EqualFold(raw[1:end], "validateByteRange") {
		return OpSpec{}, false
	}
	op.Name = "validatebyterange"
	if end < len(raw) {
		op.Arg = raw[end+1:]
	}
	op.bytes, op.byteRangeErr = compileByteRange(op.Arg)
	return op, true
}

func (table *byteRange) outside(value string) bool {
	for i := 0; i < len(value); i++ {
		if !table[value[i]] {
			return true
		}
	}
	return false
}
