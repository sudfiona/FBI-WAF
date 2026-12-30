// fusionsim compares policies over recorded module evidence without sending traffic.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"fbiwaf/internal/fusion"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readJSON(path string, limit int64, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("input must be a bounded regular JSON file")
	}
	d := json.NewDecoder(io.LimitReader(f, limit+1))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func loadPolicy(path string) (fusion.Policy, error) {
	p := fusion.DefaultPolicy()
	if path != "" {
		if err := readJSON(path, 1<<20, &p); err != nil {
			return p, err
		}
	}
	return p, p.Validate()
}

func run(args []string, out io.Writer) error {
	f := flag.NewFlagSet("fusionsim", flag.ContinueOnError)
	data := f.String("data", "", "recorded evidence dataset JSON (max 16 MiB)")
	base := f.String("baseline", "", "optional baseline policy overlay JSON (defaults to built-in policy)")
	policy := f.String("policy", "", "optional candidate policy overlay JSON")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *data == "" {
		return errors.New("usage: fusionsim -data cases.json [-baseline policy.json] [-policy candidate.json]")
	}
	b, err := loadPolicy(*base)
	if err != nil {
		return fmt.Errorf("baseline policy: %w", err)
	}
	c, err := loadPolicy(*policy)
	if err != nil {
		return fmt.Errorf("candidate policy: %w", err)
	}
	var d fusion.OfflineDataset
	if err := readJSON(*data, 16<<20, &d); err != nil {
		return fmt.Errorf("dataset: %w", err)
	}
	r, err := fusion.SimulatePolicies(d, b, c)
	if err != nil {
		return err
	}
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(r)
}
