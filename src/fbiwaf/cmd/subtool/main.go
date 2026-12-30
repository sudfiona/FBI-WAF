// Command subtool drives the FBI-WAF online update engine from a shell or a
// cron job.
//
//	subtool update   -root /var/lib/fbiwaf/ruleset -manifest https://feed/manifest.json
//	subtool status   -root /var/lib/fbiwaf/ruleset
//	subtool rollback -root /var/lib/fbiwaf/ruleset
//	subtool check    -root /var/lib/fbiwaf/ruleset -manifest file:///opt/feed/manifest.json
//
// Exit codes: 0 success, 1 failure, 2 usage error, 3 another update is already
// running (ErrBusy), 4 nothing to roll back.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fbiwaf/internal/subscribe"
	"fbiwaf/internal/update"
)

const (
	exitOK       = 0
	exitFailure  = 1
	exitUsage    = 2
	exitBusy     = 3
	exitRollback = 4
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w *os.File) {
	fmt.Fprint(w, `subtool — FBI-WAF 在线更新命令行

用法:
  subtool <command> [flags]

命令:
  update     下载并安装订阅清单里的最新版本（校验 sha256/size，原子替换，失败整批放弃）
  status     打印当前已安装版本、文件清单、历史与最近错误
  rollback   回退到上一版本
  check      只检查清单，不下载负载，报告是否有新版本

通用 flags:
  -root DIR        数据目录（必填）：current/、versions/、state.json 都在这里
  -manifest SRC    订阅清单地址：http(s) URL、file:// URL 或本地绝对路径
  -pubkey KEY      Ed25519 公钥（hex 或 base64）；配了才验签
  -timeout DUR     单次更新总超时，默认 5m
  -retries N       网络失败重试次数，默认 3
  -backoff DUR     首次重试退避，默认 1s（之后翻倍：1s/2s/4s）
  -json            以 JSON 输出结果（便于脚本消费）
  -quiet           只输出错误

退出码: 0 成功 / 1 失败 / 2 用法错误 / 3 已有更新在进行 / 4 无可回滚版本
`)
}

func run(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	cmd := args[0]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		usage(stdout)
		return exitOK
	}
	switch cmd {
	case "update", "status", "rollback", "check":
	default:
		fmt.Fprintf(stderr, "未知命令 %q\n\n", cmd)
		usage(stderr)
		return exitUsage
	}

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		root     = fs.String("root", "", "数据目录")
		rulesDir = fs.String("rulesdir", "", "活文件目录（默认 <root>/current）")
		manifest = fs.String("manifest", "", "订阅清单地址")
		pubkey   = fs.String("pubkey", "", "Ed25519 公钥（hex/base64）")
		timeout  = fs.Duration("timeout", 5*time.Minute, "单次操作总超时")
		retries  = fs.Int("retries", update.DefaultRetries, "网络失败重试次数")
		backoff  = fs.Duration("backoff", update.DefaultBackoff, "首次重试退避")
		asJSON   = fs.Bool("json", false, "JSON 输出")
		quiet    = fs.Bool("quiet", false, "只输出错误")
	)
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *root == "" {
		fmt.Fprintln(stderr, "错误: -root 必填")
		return exitUsage
	}
	if (cmd == "update" || cmd == "check") && *manifest == "" {
		fmt.Fprintln(stderr, "错误: "+cmd+" 需要 -manifest")
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "错误: 多余参数 %v\n", fs.Args())
		return exitUsage
	}

	// Progress lines go to stderr so stdout carries exactly one thing: the
	// result (one JSON document with -json, the human summary otherwise).
	// Mixing them made `subtool update -json | jq` fail.
	logf := func(format string, a ...any) {
		if *quiet {
			return
		}
		fmt.Fprintf(stderr, format+"\n", a...)
	}

	opts := update.Options{
		Root:     *root,
		RulesDir: *rulesDir,
		Manifest: *manifest,
		Retries:  *retries,
		Backoff:  *backoff,
		Logf:     logf,
	}
	if *pubkey != "" {
		key, err := subscribe.ParsePublicKey([]byte(*pubkey))
		if err != nil {
			fmt.Fprintf(stderr, "错误: %v\n", err)
			return exitUsage
		}
		opts.PublicKey = key
	}

	up, err := update.New(opts)
	if err != nil {
		fmt.Fprintf(stderr, "错误: %v\n", err)
		return exitFailure
	}

	// Ctrl-C / SIGTERM cancels the operation; the staging directory and the
	// lock are cleaned up by the deferred paths inside Update/Rollback.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	switch cmd {
	case "update":
		res, err := up.Update(ctx)
		if err != nil {
			return fail(stderr, *asJSON, err)
		}
		if *asJSON {
			emitJSON(stdout, res)
			return exitOK
		}
		if !res.Updated {
			fmt.Fprintf(stdout, "已是最新版本 %s（%d 个文件）\n", res.Version, len(res.Files))
			return exitOK
		}
		fmt.Fprintf(stdout, "更新完成: %s -> %s，%d 个文件，耗时 %dms\n", orNone(res.Previous), res.Version, len(res.Files), res.DurationMS)
		fmt.Fprintf(stdout, "热更: %s\n", res.HotReload)
		return exitOK
	case "check":
		res, err := up.Check(ctx)
		if err != nil {
			return fail(stderr, *asJSON, err)
		}
		if *asJSON {
			emitJSON(stdout, res)
			return exitOK
		}
		if res.Updated {
			fmt.Fprintf(stdout, "有新版本: 已安装 %s，订阅 %s（%d 个文件）\n", orNone(res.Previous), res.Version, len(res.Files))
		} else {
			fmt.Fprintf(stdout, "已是最新版本 %s\n", res.Version)
		}
		return exitOK
	case "status":
		st, err := up.Status()
		if err != nil {
			return fail(stderr, *asJSON, err)
		}
		if *asJSON {
			emitJSON(stdout, st)
			return exitOK
		}
		fmt.Fprintf(stdout, "数据目录: %s\n", st.Root)
		fmt.Fprintf(stdout, "活文件目录: %s\n", st.RulesDir)
		fmt.Fprintf(stdout, "订阅源:   %s\n", orNone(st.Manifest))
		fmt.Fprintf(stdout, "已安装:   %s（应用时间 %s）\n", orNone(st.Version), st.AppliedAt.Format(time.RFC3339))
		fmt.Fprintf(stdout, "可回滚到: %s\n", orNone(st.PreviousVersion))
		if st.Signed {
			fmt.Fprintln(stdout, "签名:    已配置公钥，验签开启")
		} else {
			fmt.Fprintln(stdout, "签名:    未配置公钥，跳过验签")
		}
		fmt.Fprintf(stdout, "最近检查: %s\n", st.LastCheck.Format(time.RFC3339))
		if st.LastError != "" {
			fmt.Fprintf(stdout, "最近错误: %s\n", st.LastError)
		}
		if st.Busy {
			fmt.Fprintln(stdout, "状态:    更新进行中")
		}
		fmt.Fprintf(stdout, "文件（%d）:\n", len(st.Files))
		for _, f := range st.Files {
			mark := "ok"
			if !f.OK {
				mark = "MISMATCH"
			}
			fmt.Fprintf(stdout, "  %-28s %-10s %9d  %s  %s\n", f.ID, f.Kind, f.Size, short(f.SHA256), mark)
		}
		if len(st.History) > 0 {
			fmt.Fprintf(stdout, "历史（%d）:\n", len(st.History))
			for _, h := range st.History {
				fmt.Fprintf(stdout, "  %s  %s\n", h.Version, h.AppliedAt.Format(time.RFC3339))
			}
		}
		return exitOK
	case "rollback":
		res, err := up.Rollback(ctx)
		if err != nil {
			return fail(stderr, *asJSON, err)
		}
		if *asJSON {
			emitJSON(stdout, res)
			return exitOK
		}
		fmt.Fprintf(stdout, "已回滚: %s -> %s，%d 个文件\n", orNone(res.Previous), res.Version, len(res.Files))
		fmt.Fprintf(stdout, "热更: %s\n", res.HotReload)
		return exitOK
	}
	return exitUsage
}

func fail(stderr *os.File, asJSON bool, err error) int {
	if asJSON {
		emitJSON(stderr, map[string]string{"error": err.Error()})
	} else {
		fmt.Fprintf(stderr, "错误: %v\n", err)
	}
	switch {
	case errors.Is(err, update.ErrBusy):
		return exitBusy
	case errors.Is(err, update.ErrNoRollback):
		return exitRollback
	}
	return exitFailure
}

func emitJSON(w *os.File, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func orNone(s string) string {
	if s == "" {
		return "(无)"
	}
	return s
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
