package rules

import (
	"errors"
	"sort"
)

// Compiled is an immutable candidate rule set. Compile must succeed before it
// can be published; requests continue using the previous set while it builds.
type Compiled struct {
	rules []*Rule
	files []string
}

func compileFiles(files map[string]string) (*Compiled, []error) {
	c := &Compiled{}
	for name := range files {
		c.files = append(c.files, name)
	}
	sort.Strings(c.files)
	var errs []error
	for _, name := range c.files {
		rs, es := ParseFile(name, files[name])
		c.rules = append(c.rules, rs...)
		errs = append(errs, es...)
	}
	return c, errs
}

// Compile rejects the entire candidate if any file fails to parse. It does not
// mutate an Engine, including its diagnostics and loaded-at timestamp.
func Compile(files map[string]string) (*Compiled, error) {
	c, errs := compileFiles(files)
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// Replace publishes a successfully compiled candidate in one engine lock.
// Options and the operator's disabled IDs are preserved.
func (e *Engine) Replace(c *Compiled) {
	if c == nil {
		return
	}
	e.mu.Lock()
	e.rules = c.rules
	e.files = c.files
	e.errs = nil
	e.loadedAt = nowUnix()
	e.mu.Unlock()
}
