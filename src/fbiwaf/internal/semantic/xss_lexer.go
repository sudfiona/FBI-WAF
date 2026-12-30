package semantic

import (
	"html"
	"strings"
)

// HTMLNode represents one parsed HTML/DOM tag or text segment from the XSS state-machine lexer.
type HTMLNode struct {
	Tag   string            `json:"tag"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// XSSASTReport summarizes HTML/DOM lexical parsing results.
type XSSASTReport struct {
	Nodes      []HTMLNode `json:"nodes"`
	Score      int        `json:"score"`
	Reasons    []string   `json:"reasons"`
	IsLikelyFP bool       `json:"is_likely_benign_text"`
}

var (
	xssExecTags = map[string]int{
		"script":  9,
		"svg":     6,
		"iframe":  7,
		"object":  7,
		"embed":   7,
		"math":    6,
		"applet":  8,
		"marquee": 6,
		"base":    6,
	}
	xssURIAttrs = map[string]bool{
		"href": true, "src": true, "action": true, "formaction": true,
		"xlink:href": true, "data": true, "poster": true, "background": true,
	}
)

// ParseHTMLTags extracts real HTML tag structures and attributes using a state-machine
// scanner (handling slash separators like <svg/onload=...>, unquoted attributes, and
// HTML entity encoding inside attribute values).
func ParseHTMLTags(raw string) []HTMLNode {
	s := decodeAll(raw)
	n := len(s)
	var nodes []HTMLNode
	const maxNodes = 64

	for i := 0; i < n && len(nodes) < maxNodes; i++ {
		if s[i] != '<' {
			continue
		}
		j := i + 1
		// Skip optional whitespace or closing slash
		for j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
			j++
		}
		if j >= n || s[j] == '/' || s[j] == '!' || s[j] == '?' {
			continue
		}
		if !isAlpha(s[j]) {
			continue // benign comparison like "a < 5"
		}
		tagStart := j
		for j < n && (isAlphaNum(s[j]) || s[j] == '-' || s[j] == ':') {
			j++
		}
		tagName := strings.ToLower(s[tagStart:j])
		attrs := map[string]string{}

		// Parse attributes until '>' or end of input
		for j < n && s[j] != '>' {
			// Skip whitespace and '/' separators (e.g. <svg/onload=...>)
			for j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' || s[j] == '/') {
				j++
			}
			if j >= n || s[j] == '>' {
				break
			}
			// Attribute name
			aStart := j
			for j < n && s[j] != '=' && s[j] != '>' && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' && s[j] != '/' {
				j++
			}
			aName := strings.ToLower(strings.TrimSpace(s[aStart:j]))
			for j < n && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			aVal := ""
			if j < n && s[j] == '=' {
				j++
				for j < n && (s[j] == ' ' || s[j] == '\t') {
					j++
				}
				if j < n && (s[j] == '"' || s[j] == '\'') {
					q := s[j]
					j++
					vStart := j
					for j < n && s[j] != q {
						j++
					}
					aVal = s[vStart:j]
					if j < n && s[j] == q {
						j++
					}
				} else {
					vStart := j
					for j < n && s[j] != '>' && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' {
						if s[j] == '/' && j+3 < n && strings.HasPrefix(strings.ToLower(s[j+1:]), "on") && isAlpha(s[j+3]) {
							break
						}
						j++
					}
					aVal = s[vStart:j]
				}
			}
			if aName != "" {
				attrs[aName] = html.UnescapeString(aVal)
			}
		}
		nodes = append(nodes, HTMLNode{Tag: tagName, Attrs: attrs})
		i = j
	}
	return nodes
}

// AnalyzeXSSAST evaluates parsed HTML/DOM context for executable markup,
// real tag-scoped event handlers, and decoded dangerous URI schemes.
func AnalyzeXSSAST(raw string) XSSASTReport {
	nodes := ParseHTMLTags(raw)
	rep := XSSASTReport{Nodes: nodes}
	add := func(n int, reason string) {
		rep.Score += n
		rep.Reasons = append(rep.Reasons, reason)
	}

	for _, node := range nodes {
		if pts, ok := xssExecTags[node.Tag]; ok {
			add(pts, "AST: executable tag <"+node.Tag+">")
		}
		for k, v := range node.Attrs {
			// Real attribute-position event handler: on*
			if len(k) >= 4 && strings.HasPrefix(k, "on") && isAlpha(k[2]) {
				add(8, "AST: DOM event attribute "+k+" on <"+node.Tag+">")
			}
			// srcdoc embeds active HTML inside iframe
			if k == "srcdoc" && v != "" {
				add(8, "AST: iframe srcdoc active content")
			}
			// Dangerous URI scheme inside URL-bearing attribute (after entity decode & whitespace strip)
			if xssURIAttrs[k] {
				compact := compactScheme(v)
				if strings.HasPrefix(compact, "javascript:") || strings.HasPrefix(compact, "vbscript:") {
					add(8, "AST: executable URI scheme in "+k)
				} else if strings.HasPrefix(compact, "data:text/html") {
					add(7, "AST: data:text/html URI in "+k)
				}
			}
		}
	}

	if len(nodes) == 0 && rep.Score == 0 {
		rep.IsLikelyFP = true
	}
	if rep.Score > 10 {
		rep.Score = 10
	}
	return rep
}

func compactScheme(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= ' ' {
			continue // browsers strip control chars/tabs/newlines inside scheme
		}
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isAlphaNum(c byte) bool {
	return isAlpha(c) || (c >= '0' && c <= '9')
}
