package probe

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
)

// Assessment is an explicit application policy result, not an AI prediction.
// RuleID is a stable non-sensitive identifier; raw reasons are never transmitted.
type Assessment struct {
	Risk   Risk
	RuleID string
}

func digest(s string) string {
	if len(s) > 65536 {
		s = s[:65536]
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
func (c *Client) check(ctx context.Context, hook, subject string, a Assessment) error {
	if a.Risk < High {
		return nil
	}
	if a.Risk > Critical {
		a.Risk = High
	}
	if !identifier.MatchString(a.RuleID) {
		a.RuleID = "caller-policy"
	}
	m := metadata(ctx)
	blocked := c.canBlock() && !m.Mirror
	_ = c.Report(Event{TraceID: m.TraceID, ClientIP: m.ClientIP, RiskLevel: a.Risk, HookType: hook, Statement: "rule=" + a.RuleID + ";sha256-prefix64k=" + digest(subject), ActionBlocked: blocked, IsMirrorTraffic: m.Mirror})
	if blocked {
		return ErrBlocked
	}
	return nil
}
func sqlAssessment(query string, a Assessment) Assessment {
	if a.Risk >= High {
		return a
	}
	if len(query) > 65536 {
		query = query[:65536]
	}
	s := strings.ToLower(query)
	for _, p := range []string{"union select", "or 1=1", "or '1'='1'", "; drop table", "sleep(", "benchmark("} {
		if strings.Contains(s, p) {
			return Assessment{High, "sql-literal-signature"}
		}
	}
	return a
}

type SQLExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}
type SQLQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// SQLExec inspects the SQL template, never SQL argument values. Use placeholders.
func (c *Client) SQLExec(ctx context.Context, db SQLExecutor, a Assessment, query string, args ...any) (sql.Result, error) {
	if e := c.check(ctx, "sql_exec", query, sqlAssessment(query, a)); e != nil {
		return nil, e
	}
	return db.ExecContext(ctx, query, args...)
}
func (c *Client) SQLQuery(ctx context.Context, db SQLQuerier, a Assessment, query string, args ...any) (*sql.Rows, error) {
	if e := c.check(ctx, "sql_query", query, sqlAssessment(query, a)); e != nil {
		return nil, e
	}
	return db.QueryContext(ctx, query, args...)
}

// ExecCommand executes an argument vector directly; it never adds a shell.
// Output is not captured/reported. Caller must supply a bounded context.
func (c *Client) ExecCommand(ctx context.Context, a Assessment, name string, args ...string) error {
	subject := name
	for _, arg := range args {
		if len(subject) >= 65536 {
			break
		}
		subject += "\x00" + arg[:min(len(arg), 65536-len(subject))]
	}
	if a.Risk < High && shellName(name) {
		a = Assessment{High, "explicit-shell-execution"}
	}
	if e := c.check(ctx, "command_exec", subject, a); e != nil {
		return e
	}
	return exec.CommandContext(ctx, name, args...).Run()
}
func shellName(name string) bool {
	parts := strings.Split(strings.ReplaceAll(name, "\\", "/"), "/")
	switch strings.ToLower(parts[len(parts)-1]) {
	case "sh", "bash", "dash", "zsh", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	}
	return false
}

// FileOpen is a read-only explicit hook, not a filesystem sandbox. For trusted
// filesystem confinement use os.Root (Go >=1.24) or the Linux HIPS safe-open path.
func (c *Client) FileOpen(ctx context.Context, a Assessment, path string) (*os.File, error) {
	if a.Risk < High && (strings.Contains(strings.ReplaceAll(path, "\\", "/"), "../") || path == "/etc/shadow") {
		a = Assessment{High, "sensitive-file-path"}
	}
	if e := c.check(ctx, "file_open", path, a); e != nil {
		return nil, e
	}
	return os.Open(path)
}

// FileWrite and Deserialize are explicit integration points; callers own their
// policy and decoder choice. Observe mode always executes the original action.
func (c *Client) FileWrite(ctx context.Context, a Assessment, path string, data []byte, perm os.FileMode) error {
	if e := c.check(ctx, "file_write", path, a); e != nil {
		return e
	}
	return os.WriteFile(path, data, perm)
}
func (c *Client) Deserialize(ctx context.Context, a Assessment, data []byte, decode func([]byte) error) error {
	if e := c.check(ctx, "unserialize", string(data), a); e != nil {
		return e
	}
	return decode(data)
}
