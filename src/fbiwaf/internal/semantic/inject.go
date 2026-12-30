package semantic

import (
	"net/http"
	"regexp"
	"strings"
)

var (
	reShellSep = regexp.MustCompile(`[;&|` + "`" + `]\s*[a-z/]|\$\(|%0a|\n\s*(cat|ls|id|whoami|wget|curl|bash|sh|nc)\b`)
	reSepCmd   = regexp.MustCompile(`[;&|` + "`" + `]\s*\S{0,24}\b(cat|ls|id|whoami|uname|hostname|pwd|wget|curl|nc|bash|sh|zsh|python[0-9.]*|perl|ruby|php|powershell|cmd|chmod|rm|mv|cp|echo|sleep|nslookup|socat|openssl|tar|base64|xxd|dd|ifconfig|ipconfig)\b`)
	reDataURI  = regexp.MustCompile(`data:[a-zA-Z0-9.+/-]+;[a-zA-Z0-9=+/-]*,?[A-Za-z0-9+/=]*`)
	reCmdCall  = regexp.MustCompile(`\b(eval|system|exec|passthru|shell_exec|assert|proc_open|popen|preg_replace|python[0-9.]*|perl|ruby)\s*\(`)
	reCmdName  = regexp.MustCompile(`\b(cat|ls|id|whoami|uname|hostname|pwd|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|python[0-9.]*|perl|ruby|php|powershell|pwsh|cmd|certutil|bitsadmin|chmod|chown|rm|mv|cp|echo|sleep|ping|nslookup|dig|telnet|socat|openssl|tar|gzip|base64|xxd|dd|mkfifo|ifconfig|ipconfig|systeminfo|tasklist)\b`)
	reCmdAbs   = regexp.MustCompile(`/bin/(sh|bash|dash)|/usr/bin/|/bin/|cmd\.exe|powershell\.exe|c:\\windows`)
	reRevShell = regexp.MustCompile(`/dev/tcp/|mkfifo|socket\.socket|fsockopen|new\s+socket\(`)
	reWinCmd   = regexp.MustCompile(`(cmd\s*/\s*c|powershell\s+-(c|e|enc|encodedcommand)|-encodedcommand|invoke-expression|iex\s*\(|downloadstring)`)
)

// RCE scores shell metacharacter and command-name combinations.
func RCE(raw string) []Finding {
	if len(raw) < 3 {
		return nil
	}
	// Strip inline data URIs first: "data:image/png;base64,...." contains a
	// semicolon plus the word base64 and would otherwise look like ";base64".
	s := normalize(raw)
	if strings.Contains(s, "data:") {
		s = reDataURI.ReplaceAllString(s, " ")
	}
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	sep := reSepCmd.MatchString(s) || reShellSep.MatchString(s)
	cmd := reCmdName.MatchString(s) || reCmdAbs.MatchString(s)
	if sep && cmd {
		add(9, "shell metacharacter + command")
	} else if reCmdCall.MatchString(s) || (cmd && strings.Contains(s, "$") && len(s) < 200) {
		add(4, "command invocation")
	}
	if reCmdAbs.MatchString(s) {
		add(3, "absolute executable path")
	}
	if strings.Contains(s, "${ifs}") || strings.Contains(s, "$ifs") {
		add(4, "$IFS separator")
	}
	if reRevShell.MatchString(s) {
		add(7, "reverse shell primitive")
	}
	if reWinCmd.MatchString(s) {
		add(7, "windows shell execution")
	}
	if strings.Contains(s, "`") && cmd {
		add(3, "backtick substitution")
	}
	if score < 4 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "rce",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "remote command execution: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var (
	reLFIWrapper = regexp.MustCompile(`(php|zip|phar|file|compress\.zlib|compress\.bzip2|data|expect|glob|gopher|dict|tftp|ldap|jar|netdoc|mailto)\s*://`)
	reTraversal  = regexp.MustCompile(`(\.\./|\.\.\\|%2e%2e|\.\.%2f|\.\.%5c|%252e%252e)`)
	reSensitive  = regexp.MustCompile(`(/etc/(passwd|shadow|group|hosts|issue|motd|sudoers)|/proc/self/(environ|cmdline|status|maps)|/root/\.ssh|id_rsa|\.bash_history|win\.ini|boot\.ini|web\.config|\.htaccess|\.htpasswd|/var/log/(auth|secure|apache|nginx)|/etc/nginx|\.aws/credentials|\.env\b)`)
)

// LFI scores path traversal, stream wrappers and sensitive file targets.
func LFI(raw string) []Finding {
	if len(raw) < 4 {
		return nil
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reLFIWrapper.MatchString(s) {
		add(7, "stream wrapper")
	}
	if reTraversal.MatchString(s) {
		add(5, "path traversal")
	}
	if reSensitive.MatchString(s) {
		add(6, "sensitive file target")
	}
	if strings.Contains(s, "..././") || strings.Contains(s, "..;/") || strings.Contains(s, "....//") {
		add(4, "filter-evading traversal")
	}
	if score < 4 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "lfi",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "file inclusion/ traversal: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var (
	reSSRFHost   = regexp.MustCompile(`(169\.254\.169\.254|100\.100\.100\.200|127\.0\.0\.1|0\.0\.0\.0|localhost|metadata\.google\.internal|instance-data|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\]|0177\.0\.0\.1|2130706433|0x7f000001|127\.1)`)
	reSSRFScheme = regexp.MustCompile(`(gopher|dict|tftp|ftp|ldap|ssh|smb|file|jar|netdoc|expect|phar)\s*://`)
	reSSRFAWS    = regexp.MustCompile(`(169\.254\.169\.254/latest/meta-data|/computeMetadata/v1|latest/api/token)`)
)

// SSRF scores internal targets and non-HTTP protocol schemes.
func SSRF(raw string) []Finding {
	if len(raw) < 5 {
		return nil
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reSSRFHost.MatchString(s) {
		add(6, "internal/metadata host")
	}
	if reSSRFScheme.MatchString(s) {
		add(5, "non-HTTP scheme")
	}
	if reSSRFAWS.MatchString(s) {
		add(9, "cloud metadata API path")
	}
	if strings.Contains(s, "@") && strings.Contains(s, "http") {
		add(2, "userinfo in URL")
	}
	if score < 4 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "ssrf",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "server-side request forgery: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var (
	reSSTIExpr = regexp.MustCompile(`(\{\{.*?\}\}|\$\{.*?\}|#\{.*?\}|<%.*?%>|\{\*\s*.*?\s*\*|\$\[.*?\])`)
	reSSTIMath = regexp.MustCompile(`(\{\{|\$\{|#\{)\s*[0-9]+\s*[\*\+\-/]\s*[0-9]+`)
	reSSTIPy   = regexp.MustCompile(`(__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|os\.popen|subprocess\.)`)
	reSSTIJava = regexp.MustCompile(`(getclass\(|forname\(|processbuilder|runtime\.getruntime|scriptengine|\bclass\.forname)`)
	reSSTIPhp  = regexp.MustCompile(`(system\s*\(|exec\s*\(|passthru|shell_exec|phpinfo)`)
	reSSTITwig = regexp.MustCompile(`(_self\.|_context\.|env\[)`)
)

// SSTI scores template expression evaluation primitives.
func SSTI(raw string) []Finding {
	if len(raw) < 4 {
		return nil
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reSSTIExpr.MatchString(s) {
		add(5, "template expression")
	}
	if reSSTIMath.MatchString(s) {
		add(2, "arithmetic probe")
	}
	if reSSTIPy.MatchString(s) {
		add(6, "python object traversal")
	}
	if reSSTIJava.MatchString(s) {
		add(6, "java expression execution")
	}
	if reSSTIPhp.MatchString(s) && reSSTIExpr.MatchString(s) {
		add(4, "php code execution in expression")
	}
	if reSSTITwig.MatchString(s) {
		add(3, "twig internals")
	}
	if score < 4 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "ssti",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "server-side template injection: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var (
	reXXE = regexp.MustCompile(`<!entity\s+[^>]*system|<!doctype\s+[^>]*\[|<!entity\s+%\s*\w+\s+system|&[a-z]+;.*<!entity`)
)

// XXE scores external entity declarations.
func XXE(raw string) []Finding {
	if len(raw) < 10 {
		return nil
	}
	s := normalize(raw)
	if !reXXE.MatchString(s) {
		return nil
	}
	score := 8
	if reSensitive.MatchString(s) {
		score = 10
	}
	return []Finding{{
		Type:     "xxe",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "XML external entity declaration",
		Evidence: clip(raw, 256),
	}}
}

var reLog4j = regexp.MustCompile(`\$\{(\$\{|j|jndi|lower:|upper:|::-|env:|sys:|date:)`)

// Log4j scores JNDI lookup payloads including obfuscated forms.
func Log4j(raw string) []Finding {
	if !strings.Contains(raw, "$") && !strings.Contains(raw, "%24") {
		return nil
	}
	s := normalize(raw)
	if !strings.Contains(s, "jndi") && !reLog4j.MatchString(s) {
		return nil
	}
	if !strings.Contains(s, "jndi") {
		return nil
	}
	score := 9
	if strings.Contains(s, "ldap://") || strings.Contains(s, "rmi://") || strings.Contains(s, "dns://") {
		score = 10
	}
	return []Finding{{
		Type:     "log4j",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "Log4Shell JNDI lookup",
		Evidence: clip(raw, 256),
	}}
}

var (
	reJavaSerial = regexp.MustCompile(`(rO0AB|aced0005|ysoserial|java\.io\.ObjectInputStream|commons-collections|commoncollections)`)
	rePHPSerial  = regexp.MustCompile(`(^|[&;{])\s*[oa]:\d+:`)
	reDotNetSer  = regexp.MustCompile(`(AAEAAAD/////|ViewState|TypeNameHandling|BinaryFormatter|ObjectStateFormatter)`)
	rePythonSer  = regexp.MustCompile(`(__reduce__|!!python/object|c__builtin__\s*\nc__|cos\s*\nsystem)`)
)

// Deserialization scores serialized payload signatures.
func Deserialization(raw string, hdr http.Header) []Finding {
	s := raw
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reJavaSerial.MatchString(s) {
		add(9, "java serialized stream")
	}
	if rePHPSerial.MatchString(s) {
		add(7, "php object injection")
	}
	if reDotNetSer.MatchString(s) {
		add(8, ".net serialized stream")
	}
	if rePythonSer.MatchString(s) {
		add(8, "python pickle/yaml")
	}
	if hdr != nil {
		if strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "x-java-serialized-object") {
			add(4, "java serialized content-type")
		}
	}
	if score < 5 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "deserialization",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "insecure deserialization: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var (
	reWebShell     = regexp.MustCompile(`(eval\s*\(|assert\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|popen\s*\(|proc_open\s*\(|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|create_function\s*\(|preg_replace\s*\(.*?/e|\$_post\[|\$_request\[|runtime\.getruntime\(\)\.exec|processbuilder|defineclass|class\.forname|scriptengine|request\.getparameter)`)
	reWebShellTiny = regexp.MustCompile(`<\?php\s+@?\$_\w+\[`)
)

// WebShell scores code-execution constructs that typically appear in shells.
func WebShell(raw string) []Finding {
	if len(raw) < 8 {
		return nil
	}
	s := normalize(raw)
	score := 0
	var why []string
	add := func(n int, r string) { score += n; why = append(why, r) }

	if reWebShellTiny.MatchString(s) {
		add(9, "php one-liner shell")
	}
	if reWebShell.MatchString(s) {
		add(6, "dynamic code execution")
	}
	if strings.Contains(s, "<%") && strings.Contains(s, "runtime") {
		add(4, "jsp shell construct")
	}
	if score < 5 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "webshell",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "webshell / dynamic code injection: " + strings.Join(dedup(why), ", "),
		Evidence: clip(raw, 256),
	}}
}

var scannerUA = []string{
	"sqlmap", "nikto", "acunetix", "nessus", "nmap", "masscan", "zgrab", "dirbuster",
	"gobuster", "dirsearch", "wfuzz", "ffuf", "wpscan", "joomscan", "nuclei", "xray",
	"awvs", "appscan", "netsparker", "qualys", "openvas", "httpx", "feroxbuster",
	"burpcollaborator", "python-requests/2.7", "go-http-client/1.1", "zgrab/0.x",
}

// Scanner scores known security-tool user agents and headers.
func Scanner(ua string, hdr http.Header) []Finding {
	score := 0
	var why []string
	lua := strings.ToLower(ua)
	for _, k := range scannerUA {
		if strings.Contains(lua, k) {
			score += 5
			why = append(why, "scanner UA: "+k)
			break
		}
	}
	if hdr != nil {
		if hdr.Get("X-Scanner") != "" || hdr.Get("X-Ascan-Memo") != "" || hdr.Get("Acunetix-Product") != "" {
			score += 5
			why = append(why, "scanner header")
		}
	}
	if score == 0 {
		return nil
	}
	if score > 10 {
		score = 10
	}
	return []Finding{{
		Type:     "scanner",
		Severity: severityOf(score),
		Score:    score,
		Msg:      "vulnerability scanner detected: " + strings.Join(why, ", "),
		Evidence: clip(ua, 120),
	}}
}
