package audit

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// scanSystemLocale records bounded, read-only locale / code-page observations.
// Missing evidence is not safety for CVE-2026-128988.
func scanSystemLocale(r *Report) {
	if r == nil {
		return
	}
	observed := 0
	switch runtime.GOOS {
	case "windows":
		observed += scanWindowsANSICodePage(r)
	default:
		observed += scanPOSIXLocaleHints(r)
	}
	if observed == 0 {
		r.AddCheck("system_locale", "PARTIAL",
			"No readable locale/code-page evidence within bounded discovery; LC_*/ANSI observations are not proof of the PHP worker locale; missing evidence is not safety for legacy charset shell escaping")
		return
	}
	r.AddCheck("system_locale", "PARTIAL",
		fmt.Sprintf("Recorded %d locale/code-page observation(s); not attested as the PHP-FPM/Apache worker locale; shell charset may differ", observed))
}

func scanPOSIXLocaleHints(r *Report) int {
	n := 0
	// Prefer on-disk defaults over the scanner process environment (which may differ from workers).
	for _, path := range []string{"/etc/default/locale", "/etc/locale.conf"} {
		b, err := ReadRegular(path, 64<<10)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			up := strings.ToUpper(line)
			if strings.HasPrefix(up, "LANG=") || strings.HasPrefix(up, "LC_ALL=") || strings.HasPrefix(up, "LC_CTYPE=") {
				r.AddEvidence(Evidence{
					Type:     "system_locale",
					Name:     strings.SplitN(line, "=", 2)[0],
					Source:   "system locale configuration (static text)",
					Location: path,
					Detail:   redactSnippet(line),
					Interpretation: "SYSTEM_LOCALE_OBSERVED_NOT_PHP_WORKER_LOCALE_ATTESTATION",
				})
				n++
			}
		}
	}
	// Supplement with process env only as a weak hint.
	for _, key := range []string{"LANG", "LC_ALL", "LC_CTYPE"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			r.AddEvidence(Evidence{
				Type:     "system_locale",
				Name:     key,
				Source:   "scanner process environment (weak hint)",
				Location: "env:" + key,
				Detail:   key + "=" + redactSnippet(v) + "; scanner_process_only=not_php_worker",
				Interpretation: "SCANNER_ENV_LOCALE_HINT_NOT_WORKER_ATTESTATION",
			})
			n++
		}
	}
	return n
}

func scanWindowsANSICodePage(r *Report) int {
	// Best-effort: GetACP via kernel32 when available through existing Windows helpers.
	cp, ok := windowsANSICodePage()
	if !ok {
		return 0
	}
	r.AddEvidence(Evidence{
		Type:     "windows_ansi_codepage",
		Name:     "ACP",
		Source:   "Windows ANSI code page (GetACP)",
		Location: "windows:acp",
		Detail:   fmt.Sprintf("codepage=%d; double_byte_risk_pages=932,936,949,950", cp),
		Interpretation: "WINDOWS_ANSI_CODEPAGE_OBSERVED_NOT_PHP_WORKER_ATTESTATION",
	})
	return 1
}
