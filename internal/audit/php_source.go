package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxPHPSourceRoots     = 8
	maxPHPSourceFiles     = 400
	maxPHPSourceBytes     = 256 << 10
	maxPHPSourceDepth     = 6
	maxPHPSourceEntries   = 12000
	maxPHPSourceDuration  = 45 * time.Second
)

var (
	rePHPVirtual     = regexp.MustCompile(`(?i)\bvirtual\s*\(`)
	rePHPMail        = regexp.MustCompile(`(?i)\bmail\s*\(`)
	rePHPEscapeshell = regexp.MustCompile(`(?i)\bescapeshell(?:cmd|arg)\s*\(`)
	rePHPSetlocale   = regexp.MustCompile(`(?i)\bsetlocale\s*\(`)
	rePHPMysqlCharset = regexp.MustCompile(`(?i)(?:mysqli_set_charset\s*\(|->\s*set_charset\s*\(|charset\s*=\s*['\"]?gb18030|PDO::MYSQL_ATTR|mysql:.*?charset=gb18030)`)
)

var phpSourceSkipDir = map[string]bool{
	"vendor": true, "node_modules": true, ".git": true, ".svn": true,
	"cache": true, "tmp": true, "temp": true,
}

// scanPHPSourceRoots performs optional, bounded, read-only static PHP source analysis.
func scanPHPSourceRoots(r *Report, roots []string) {
	if len(roots) == 0 {
		r.AddCheck("php_source_analysis", "NOT_REQUESTED",
			"Supply --php-source-root DIR for optional bounded static analysis (virtual/mail/escapeshell/setlocale/gb18030); no PHP execution")
		return
	}
	if len(roots) > maxPHPSourceRoots {
		roots = roots[:maxPHPSourceRoots]
		r.AddWarning("php-source-root limited to 8 directories")
	}
	start := time.Now()
	state := &phpSourceState{seen: map[string]bool{}}
	for _, root := range roots {
		if time.Since(start) > maxPHPSourceDuration {
			state.truncated = true
			break
		}
		state.walk(r, root, root, 0, start)
	}
	status := "PARTIAL"
	if state.truncated {
		status = "TRUNCATED"
	}
	if state.accessErrors > 0 && state.files == 0 {
		status = "INCOMPLETE"
	}
	r.AddCheck("php_source_analysis", status, fmt.Sprintf(
		"Inspected %d PHP source file(s) under %d root(s); %d pattern hits; %d skipped (vendor/symlink/oversized/unreadable); %d access errors; static patterns only — not execution or exploit proof; secrets redacted",
		state.files, len(roots), state.hits, state.skipped, state.accessErrors,
	))
}

type phpSourceState struct {
	seen         map[string]bool
	files        int
	hits         int
	skipped      int
	accessErrors int
	entries      int
	truncated     bool
}

func (s *phpSourceState) walk(r *Report, root, dir string, depth int, start time.Time) {
	if s.truncated || depth > maxPHPSourceDepth || s.entries >= maxPHPSourceEntries {
		s.truncated = true
		return
	}
	if time.Since(start) > maxPHPSourceDuration {
		s.truncated = true
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		s.accessErrors++
		return
	}
	for _, ent := range ents {
		s.entries++
		if s.entries >= maxPHPSourceEntries || s.files >= maxPHPSourceFiles {
			s.truncated = true
			return
		}
		name := ent.Name()
		full := filepath.Join(dir, name)
		if ent.IsDir() {
			if phpSourceSkipDir[strings.ToLower(name)] {
				s.skipped++
				continue
			}
			fi, err := os.Lstat(full)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 {
				s.skipped++
				continue
			}
			s.walk(r, root, full, depth+1, start)
			continue
		}
		low := strings.ToLower(name)
		if !strings.HasSuffix(low, ".php") && !strings.HasSuffix(low, ".phtml") && !strings.HasSuffix(low, ".inc") {
			continue
		}
		key := normalizeInstallPath(full)
		if s.seen[key] {
			continue
		}
		s.seen[key] = true
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			s.skipped++
			continue
		}
		if fi.Size() > maxPHPSourceBytes {
			s.skipped++
			continue
		}
		b, err := ReadRegular(full, maxPHPSourceBytes)
		if err != nil {
			s.accessErrors++
			s.skipped++
			continue
		}
		s.files++
		s.scanFile(r, full, string(b))
	}
}

func (s *phpSourceState) scanFile(r *Report, path, content string) {
	lines := strings.Split(content, "\n")
	for i, ln := range lines {
		lineNo := i + 1
		switch {
		case rePHPVirtual.MatchString(ln):
			s.emit(r, "php_source_virtual", path, lineNo, ln)
		case rePHPMail.MatchString(ln) && mailArityHint(ln):
			s.emit(r, "php_source_mail_extra", path, lineNo, ln)
		case rePHPEscapeshell.MatchString(ln):
			s.emit(r, "php_source_escapeshell", path, lineNo, ln)
		case rePHPSetlocale.MatchString(ln):
			s.emit(r, "php_source_setlocale", path, lineNo, ln)
		case rePHPMysqlCharset.MatchString(ln):
			s.emit(r, "php_source_mysql_charset", path, lineNo, ln)
		}
	}
}

func mailArityHint(line string) bool {
	// Heuristic: fifth-argument risk when mail( appears with ≥4 commas outside strings — conservative LOW confidence.
	// Count commas roughly; require at least 4 separators suggesting 5 args.
	commas := strings.Count(line, ",")
	return commas >= 4
}

func (s *phpSourceState) emit(r *Report, typ, path string, line int, raw string) {
	s.hits++
	r.AddEvidence(Evidence{
		Type:     typ,
		Name:     filepath.Base(path),
		Source:   "bounded static PHP source analysis (no execution)",
		Location: path,
		Detail:   fmt.Sprintf("line=%d; %s", line, redactSnippet(raw)),
		Interpretation: "STATIC_SOURCE_PATTERN_NOT_PROOF_OF_RUNTIME_REACHABILITY_OR_EXPLOITABILITY",
	})
}
