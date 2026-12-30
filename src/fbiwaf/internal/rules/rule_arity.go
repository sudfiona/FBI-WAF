package rules

import (
	"fmt"
	"strings"
)

// A complete action argument can still declare a chain even when the suffix is
// malformed. Retain only its actions to discard that chain's remaining tails;
// never compile the invalid rule's operator or prepare its file resources.
func ruleArityRecovery(actions string) *Rule {
	if actions == "" {
		return nil
	}
	return &Rule{Actions: parseActions(actions)}
}

// scanArgs reads the final actions argument, requiring the normalized logical
// line to end there. Unlike scanToken, a closing wrapper ends this argument
// immediately, so adjacent tokens cannot be absorbed into the action list.
func scanArgs(s string) (string, string, error) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", fmt.Errorf("unexpected end of line")
	}
	end := -1
	switch s[0] {
	case '\'', '"':
		quote := s[0]
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			} else if s[i] == quote {
				end = i + 1
				break
			}
		}
		if end < 0 {
			return "", "", fmt.Errorf("unterminated quote")
		}
	case '[':
		depth := 1
		var quote byte
		for i := 1; i < len(s); i++ {
			c := s[i]
			if quote != 0 {
				if c == '\\' && i+1 < len(s) {
					i++
				} else if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"':
				quote = c
			case '[':
				depth++
			case ']':
				depth--
			}
			if depth == 0 {
				end = i + 1
				break
			}
		}
		if end < 0 {
			return "", "", fmt.Errorf("unterminated bracket actions")
		}
	default:
		token, rest, err := scanToken(s)
		if err != nil {
			return "", "", err
		}
		end = len(s) - len(rest)
		if strings.Trim(rest, " \t") == "" {
			return token, "", nil
		}
	}
	if strings.Trim(s[end:], " \t") != "" {
		return s[:end], "", fmt.Errorf("unexpected trailing input after actions")
	}
	return s[:end], "", nil
}
