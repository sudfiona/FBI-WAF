package rules

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxPhraseFileBytes = 1 << 20
const maxPhraseFiles = 16
const maxFilePhrases = 8192

// prepareFilePhrases reads only at configuration load. Root.Open confines file
// resolution (including symlinks) to the rule source directory, without a
// check-then-open escape window. No request performs filesystem or network IO.
func (op *OpSpec) prepareFilePhrases(source string) {
	if op.Name != "pmfromfile" && op.Name != "pmf" {
		return
	}
	op.phrases, op.fileErr = loadFilePhrases(source, op.Arg)
}

func loadFilePhrases(source, argument string) (*phraseMatcher, error) {
	var patterns []string
	err := loadLocalRuleFiles(source, argument, maxPhraseFiles, func(data []byte) error {
		for _, line := range bytes.Split(data, []byte{'\n'}) {
			line = bytes.TrimSuffix(line, []byte{'\r'})
			nonspace := bytes.TrimLeftFunc(line, func(r rune) bool { return r <= 127 && phraseSpace(byte(r)) })
			if len(nonspace) == 0 || nonspace[0] == '#' {
				continue
			}
			patterns = append(patterns, string(line))
			if len(patterns) > maxFilePhrases {
				return fmt.Errorf("phrase count exceeds %d", maxFilePhrases)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return compilePhraseList(patterns), nil
}

// loadLocalRuleFiles shares the same bounded, confined resource contract across
// file operators. The callback runs only after a complete regular-file read.
func loadLocalRuleFiles(source, argument string, maxFiles int, consume func([]byte) error) error {
	files := strings.FieldsFunc(argument, func(r rune) bool { return r <= 127 && phraseSpace(byte(r)) })
	if len(files) == 0 || len(files) > maxFiles {
		return fmt.Errorf("expected 1-%d relative file names", maxFiles)
	}
	root, err := os.OpenRoot(filepath.Dir(source))
	if err != nil {
		return fmt.Errorf("source directory unavailable")
	}
	defer root.Close()
	total := 0
	for _, name := range files {
		// Keep a portable path contract: no URL, drive/ADS, parent traversal or
		// backslash interpretation differences between Windows and Unix.
		if !filepath.IsLocal(name) || strings.ContainsAny(name, ":\\\x00") || strings.Contains(name, "%{") {
			return fmt.Errorf("file name must remain inside the rule directory")
		}
		// Reject existing special files before opening (a FIFO open may block).
		// The operator controls this configuration directory; concurrent hostile
		// replacement with special files is outside the local-file load contract.
		before, err := root.Stat(name)
		if err != nil {
			return fmt.Errorf("data file unavailable")
		}
		if !before.Mode().IsRegular() {
			return fmt.Errorf("data resource must be a regular file")
		}
		f, err := root.Open(name)
		if err != nil {
			return fmt.Errorf("data file unavailable")
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			f.Close()
			return fmt.Errorf("data resource must be a regular file")
		}
		if st.Size() > int64(maxPhraseFileBytes-total) {
			f.Close()
			return fmt.Errorf("data files exceed 1 MiB")
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(maxPhraseFileBytes-total)+1))
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return fmt.Errorf("data file read failed")
		}
		total += len(data)
		if total > maxPhraseFileBytes {
			return fmt.Errorf("data files exceed 1 MiB")
		}
		if err := consume(data); err != nil {
			return err
		}
	}
	return nil
}
