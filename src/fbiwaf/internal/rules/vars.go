package rules

import (
	"sort"
	"strconv"
	"strings"

	"fbiwaf/internal/tx"
)

// getVar resolves one variable reference to its candidate values.
// For *_NAMES collections the values are the key names themselves.
func (e *Engine) getVar(t *tx.Transaction, vs VarSpec) []string {
	name := strings.ToUpper(vs.Name)
	param := vs.Param
	if t.BodyAccessOff && requestBodyVariable(name) {
		return nil
	}

	switch name {
	case "UNCONDITIONAL", "REMOTE_USER", "AUTH_TYPE":
		return []string{""}
	case "ARGS":
		out := make([]string, 0, len(t.Args.All))
		for _, p := range t.Args.All {
			if !requestArgumentVisible(t, p) {
				continue
			}
			if param != "" && !strings.EqualFold(p.Name, param) {
				continue
			}
			out = append(out, p.Value)
		}
		return out
	case "ARGS_NAMES":
		if param != "" {
			return nil
		}
		seen := map[string]bool{}
		var out []string
		for _, p := range t.Args.All {
			if requestArgumentVisible(t, p) && !seen[p.Name] {
				seen[p.Name] = true
				out = append(out, p.Name)
			}
		}
		sort.Strings(out)
		return out
	case "ARGS_GET":
		return filterArgs(t, "get", param, false)
	case "ARGS_POST":
		return filterArgs(t, "post", param, false)
	case "ARGS_COOKIES", "ARGS_COOKIE":
		return filterArgs(t, "cookie", param, false)
	case "REQUEST_HEADERS":
		if param != "" {
			return t.Header.Values(param)
		}
		var out []string
		for _, v := range t.Header {
			out = append(out, v...)
		}
		return out
	case "REQUEST_HEADERS_NAMES":
		var out []string
		for k := range t.Header {
			out = append(out, k)
		}
		return out
	case "REQUEST_COOKIES":
		return filterArgs(t, "cookie", param, false)
	case "REQUEST_COOKIES_NAMES":
		var out []string
		for _, p := range t.Args.All {
			if p.Where == "cookie" {
				out = append(out, p.Name)
			}
		}
		return out
	case "REQUEST_URI", "REQUEST_URI_RAW":
		if t.Query != "" {
			return []string{t.Path + "?" + t.Query}
		}
		return []string{t.Path}
	case "REQUEST_FILENAME", "REQUEST_PATH":
		return []string{t.Path}
	case "REQUEST_BASENAME":
		parts := strings.Split(t.Path, "/")
		return []string{parts[len(parts)-1]}
	case "REQUEST_URI_LENGTH":
		return []string{strconv.Itoa(len(t.RequestURI))}
	case "QUERY_STRING":
		return []string{t.Query}
	case "REQUEST_METHOD":
		return []string{t.Method}
	case "REQUEST_PROTOCOL":
		return []string{t.Proto}
	case "REQUEST_SCHEME":
		return []string{t.Scheme}
	case "REQUEST_LINE":
		return []string{t.Method + " " + t.RequestURI + " " + t.Proto}
	case "REQUEST_BODY", "REQUEST_BODY_LENGTH":
		if name == "REQUEST_BODY_LENGTH" {
			return []string{strconv.Itoa(len(t.Body))}
		}
		return []string{t.BodyStr()}
	case "REQUEST_CONTENT_TYPE", "CONTENT_TYPE":
		return []string{t.Header.Get("Content-Type")}
	case "CONTENT_LENGTH":
		return []string{t.Header.Get("Content-Length")}
	case "USER_AGENT":
		return []string{t.Header.Get("User-Agent")}
	case "REFERER":
		return []string{t.Header.Get("Referer")}
	case "HOST":
		return []string{t.Host}
	case "REMOTE_ADDR", "CLIENT_IP":
		if t.RemoteIP.IsValid() {
			return []string{t.RemoteIP.String()}
		}
		return []string{""}
	case "REMOTE_PORT":
		return []string{t.RemotePort}
	case "REMOTE_HOST":
		return []string{t.Host}
	case "SERVER_NAME":
		return []string{t.Host}
	case "SERVER_ADDR":
		return []string{t.ServerAddr}
	case "SERVER_PORT":
		if t.Scheme == "https" {
			return []string{"443"}
		}
		return []string{"80"}
	case "REQUEST_HEADERS_COUNT":
		return []string{strconv.Itoa(len(t.Header))}
	case "ARGS_COUNT":
		count := 0
		for _, p := range t.Args.All {
			if requestArgumentVisible(t, p) {
				count++
			}
		}
		return []string{strconv.Itoa(count)}
	case "FILES":
		// ModSecurity 语义：FILES = 上传字段名（表单 name）
		out := make([]string, 0, len(t.Files))
		for k := range t.Files {
			if param != "" && !strings.EqualFold(k, param) {
				continue
			}
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	case "FILES_NAMES":
		// ModSecurity 语义：FILES_NAMES = 客户端原始文件名
		var out []string
		for k, v := range t.Files {
			if param != "" && !strings.EqualFold(k, param) {
				continue
			}
			out = append(out, v...)
		}
		return out
	case "FILES_SIZES":
		out := make([]string, 0, len(t.Files))
		for _, v := range t.Files {
			out = append(out, strconv.Itoa(len(v)))
		}
		return out
	case "TX":
		if param == "" {
			return nil
		}
		return []string{t.GetTX(param)}
	case "MATCHED_VAR":
		return []string{t.MatchedVal}
	case "MATCHED_VAR_NAME":
		return []string{t.MatchedVar}
	case "MATCHED_VARS":
		return []string{t.MatchedVar}
	case "RESPONSE_STATUS":
		if t.Resp == nil {
			return []string{"0"}
		}
		return []string{strconv.Itoa(t.Resp.Status)}
	case "RESPONSE_BODY":
		if t.RespAccessOff || t.Resp == nil {
			return nil
		}
		return []string{string(t.Resp.Body)}
	case "RESPONSE_BODY_LENGTH":
		if t.RespAccessOff {
			return nil
		}
		if t.Resp == nil {
			return []string{"0"}
		}
		return []string{strconv.Itoa(len(t.Resp.Body))}
	case "RESPONSE_CONTENT_TYPE":
		if t.Resp == nil {
			return nil
		}
		return []string{t.Resp.ContentType}
	case "RESPONSE_HEADERS":
		if t.Resp == nil {
			return nil
		}
		if param != "" {
			return t.Resp.Header.Values(param)
		}
		var out []string
		for _, v := range t.Resp.Header {
			out = append(out, v...)
		}
		return out
	case "RESPONSE_HEADERS_NAMES":
		if t.Resp == nil {
			return nil
		}
		var out []string
		for k := range t.Resp.Header {
			out = append(out, k)
		}
		return out
	case "GEO":
		if param == "" {
			return nil
		}
		return []string{t.GetTX("geo_" + strings.ToLower(param))}
	case "SESSION":
		if param == "" {
			return nil
		}
		return []string{t.GetTX("session." + param)}
	case "IP":
		if t.RemoteIP.IsValid() {
			return []string{t.RemoteIP.String()}
		}
		return nil
	case "DURATION":
		return []string{strconv.FormatInt(int64(t.Start.UnixMilli()), 10)}
	}
	return nil
}

func filterArgs(t *tx.Transaction, where, param string, names bool) []string {
	var out []string
	for _, p := range t.Args.All {
		if p.Where != where || !requestArgumentVisible(t, p) {
			continue
		}
		if param != "" && !strings.EqualFold(p.Name, param) {
			continue
		}
		if names {
			out = append(out, p.Name)
		} else {
			out = append(out, p.Value)
		}
	}
	return out
}

// expandMacros substitutes %{...} references with transaction values.
func (e *Engine) expandMacros(s string, t *tx.Transaction) string {
	if !strings.Contains(s, "%{") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], "%{")
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+j])
		start := i + j + 2
		end := strings.IndexByte(s[start:], '}')
		if end < 0 {
			b.WriteString(s[i+j:])
			break
		}
		ref := s[start : start+end]
		vs := VarSpec{}
		if k := strings.IndexAny(ref, ":."); k >= 0 {
			vs.Name = strings.ToUpper(ref[:k])
			vs.Param = ref[k+1:]
		} else {
			vs.Name = strings.ToUpper(ref)
		}
		vals := e.getVar(t, vs)
		if len(vals) > 0 {
			b.WriteString(vals[0])
		}
		i = start + end + 1
	}
	return b.String()
}
