// modeltool trains, evaluates and signs local character n-gram models.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"fbiwaf/internal/ml"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if e := run(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: modeltool train|eval|release [flags]")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	data := f.String("data", "", "dataset JSON path")
	model := f.String("model", "", "candidate artifact path")
	out := f.String("out", "", "new artifact path (must not exist)")
	mode := f.String("mode", "low", "low|standard|high")
	version := f.String("version", "", "explicit model version")
	epochs := f.Int("epochs", 100, "full-batch optimization epochs")
	lr := f.Float64("learning-rate", 1, "gradient step size")
	l2 := f.Float64("l2", .001, "L2 regularization")
	threshold := f.Float64("threshold", .5, "decision score threshold fixed before eval")
	keyFile := f.String("signing-key", "", "file containing hex Ed25519 private key (64 bytes)")
	gatesFile := f.String("gates", "", "optional stricter Gates JSON file")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *data == "" {
		return errors.New("-data is required")
	}
	d, e := ml.ReadDataset(*data)
	if e != nil {
		return e
	}
	switch args[0] {
	case "train":
		if *out == "" || *version == "" {
			return errors.New("train requires -out and -version")
		}
		a, e := ml.Train(ctx, d, ml.TrainOptions{Mode: *mode, Version: *version, Epochs: *epochs, LearningRate: *lr, L2: *l2, Threshold: *threshold})
		if e != nil {
			return e
		}
		if e = ml.Save(*out, a, nil); e != nil {
			return e
		}
		return printJSON(a.Meta)
	case "eval", "release":
		if *model == "" {
			return errors.New("-model is required")
		}
		m, e := ml.LoadCandidate(*model)
		if e != nil {
			return e
		}
		if args[0] == "eval" {
			r, e := ml.Evaluate(ctx, m, d)
			if e != nil {
				return e
			}
			return printJSON(r)
		}
		if *out == "" || *keyFile == "" {
			return errors.New("release requires -out and -signing-key")
		}
		g, e := ml.DefaultGates(m.Meta().Mode)
		if e != nil {
			return e
		}
		if *gatesFile != "" {
			b, e := os.ReadFile(*gatesFile)
			if e != nil {
				return e
			}
			if e = json.Unmarshal(b, &g); e != nil {
				return e
			}
		}
		// Never accept weaker latency gates than the mode inference budget.
		base, _ := ml.DefaultGates(m.Meta().Mode)
		if g.MaxP95Nanos > base.MaxP95Nanos {
			return errors.New("latency gate exceeds mode budget")
		}
		b, e := os.ReadFile(*keyFile)
		if e != nil {
			return e
		}
		var keyText string
		for _, c := range b {
			if c != '\r' && c != '\n' {
				keyText += string(c)
			}
		}
		key, e := hex.DecodeString(keyText)
		if e != nil || len(key) != ed25519.PrivateKeySize {
			return errors.New("invalid hex Ed25519 signing key")
		}
		r, e := ml.Release(ctx, m, d, g, *out, ed25519.PrivateKey(key))
		if e != nil {
			return e
		}
		return printJSON(r)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
