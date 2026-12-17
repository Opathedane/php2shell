package audit

import (
	"strings"
)

func baseFinding(meta AdvisoryCVE) ConditionFinding {
	return ConditionFinding{
		CVE:       meta.CVE,
		GHSA:      meta.GHSA,
		Title:     meta.Title,
		Component: meta.Component,
	}
}

// CVE-2026-151113 — mod_php + PHP-backed ErrorDocument.
func assessApacheErrorDocumentUAF(r *Report, meta AdvisoryCVE) []ConditionFinding {
	f := baseFinding(meta)
	f.CoverageLimitations = []string{
		"Apache merge order, IfModule/IfDefine, and full .htaccess inheritance are not simulated",
		"PHP-FPM/CGI are not affected by this apache2handler lifecycle issue",
		"Observed ErrorDocument text is not proof the error path reaches mod_php at request time",
	}
	hasMod := hostHasModPHP(r)
	docs := evidenceByTypes(r, "apache_errordocument", "apache_htaccess_errordocument")
	apacheSeen := len(evidenceByTypes(r, "apache_vhost_config", "apache_mod_php_module", "apache_php_handler_config", "apache_configuration_root")) > 0 ||
		len(docs) > 0 || hasMod

	if !apacheSeen && !hasMod {
		// Check coverage for apache_configuration status
		for _, c := range r.Coverage {
			if c.Name == "apache_configuration" && (c.Status == "NOT_APPLICABLE" || c.Status == "NOT_SUPPORTED") {
				f.Status = ConditionNotApplicable
				f.ConfigStatus = ConditionNotApplicable
				f.Qualification = "No Apache HTTP Server configuration observed in scan coverage."
				f.RequiredAction = "No apache2handler condition assessment applicable within this scan scope."
				return []ConditionFinding{f}
			}
		}
	}

	phpBacked := false
	for _, e := range docs {
		detail := strings.ToLower(e.Detail + " " + e.Name + " " + e.Location)
		if strings.Contains(detail, ".php") || strings.Contains(detail, "application/x-httpd-php") {
			phpBacked = true
			f.Evidence = append(f.Evidence, ConditionEvidence{
				SourceFile: e.Location, Snippet: redactSnippet(e.Detail), Confidence: "MEDIUM",
				Detail: "PHP-backed ErrorDocument candidate", EvidenceType: e.Type,
			})
		} else {
			f.Evidence = append(f.Evidence, ConditionEvidence{
				SourceFile: e.Location, Snippet: redactSnippet(e.Detail), Confidence: "LOW",
				Detail: "ErrorDocument observed (handler target not confirmed as PHP)", EvidenceType: e.Type,
			})
		}
	}

	switch {
	case hasMod && phpBacked:
		f.Status = ConditionObserved
		f.ConfigStatus = ConditionObserved
		f.Confidence = "MEDIUM"
		f.RequiredAction = "Upgrade mod_php to the Dec 2026 fixed release, or replace PHP-backed ErrorDocument 400/500 with Apache default/static responses; prefer PHP-FPM to remove the affected in-process lifecycle."
		f.Qualification = "mod_php hints and PHP-backed ErrorDocument text were observed. This is not proof of exploitability or that the active SAPI is mod_php."
	case hasMod && len(docs) == 0:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"ErrorDocument directives not observed or not readable within bounded Apache discovery"}
		f.Confidence = "LOW"
		f.RequiredAction = "Inventory ErrorDocument directives (including inherited/vhost/.htaccess) and upgrade mod_php; temporary mitigation: ErrorDocument 400 default / 500 default."
		f.Qualification = "mod_php-related configuration was observed but ErrorDocument prerequisites are unresolved."
	case hasMod && !phpBacked && len(docs) > 0:
		f.Status = ConditionPartial
		f.ConfigStatus = ConditionPartial
		f.Confidence = "LOW"
		f.UnresolvedPrereqs = []string{"ErrorDocument targets not confirmed as PHP-handled"}
		f.RequiredAction = "Confirm whether ErrorDocument targets are handled by mod_php; upgrade regardless when version is below upstream fix."
		f.Qualification = "ErrorDocument directives observed; PHP-backed routing not confirmed."
	case !hasMod && len(docs) > 0:
		f.Status = ConditionPartial
		f.ConfigStatus = ConditionPartial
		f.UnresolvedPrereqs = []string{"mod_php / apache2handler not confirmed"}
		f.Confidence = "LOW"
		f.RequiredAction = "Confirm whether PHP runs as apache2handler; CVE-2026-151113 does not apply to PHP-FPM/CGI."
		f.Qualification = "ErrorDocument evidence without confirmed mod_php."
	default:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"mod_php not confirmed", "ErrorDocument not observed"}
		f.Confidence = "LOW"
		f.RequiredAction = "Complete Apache/mod_php inventory before clearing this condition; missing evidence is not safety."
		f.Qualification = "Prerequisites for CVE-2026-151113 unresolved within scan coverage."
	}
	return []ConditionFinding{f}
}

// CVE-2026-150630 — mod_php + virtual()/SSI includes.
func assessApacheVirtualSSI(r *Report, meta AdvisoryCVE) []ConditionFinding {
	f := baseFinding(meta)
	f.CoverageLimitations = []string{
		"Application use of virtual() requires source or runtime evidence; config SSI flags are incomplete",
		"Disabling virtual() alone does not prevent PHP-backed SSI includes",
		"PHP-FPM/CGI are not affected",
	}
	hasMod := hostHasModPHP(r)
	ssi := evidenceByTypes(r, "apache_ssi_includes", "apache_htaccess_ssi")
	srcVirtual := evidenceByTypes(r, "php_source_virtual")

	if !hasMod && len(ssi) == 0 && len(srcVirtual) == 0 {
		for _, c := range r.Coverage {
			if c.Name == "apache_configuration" && (c.Status == "NOT_APPLICABLE" || c.Status == "NOT_SUPPORTED") {
				f.Status = ConditionNotApplicable
				f.ConfigStatus = ConditionNotApplicable
				f.Qualification = "No Apache/mod_php SSI or virtual() evidence in scan coverage."
				f.RequiredAction = "No apache2handler include-abort condition assessment applicable within this scan scope."
				return []ConditionFinding{f}
			}
		}
	}

	for _, e := range append(ssi, srcVirtual...) {
		f.Evidence = append(f.Evidence, ConditionEvidence{
			SourceFile: e.Location, LineNumber: lineFromDetail(e.Detail), Snippet: redactSnippet(e.Detail),
			Confidence: "MEDIUM", Detail: e.Type, EvidenceType: e.Type,
		})
	}

	switch {
	case hasMod && (len(ssi) > 0 || len(srcVirtual) > 0):
		f.Status = ConditionObserved
		f.ConfigStatus = ConditionObserved
		f.Confidence = "MEDIUM"
		f.RequiredAction = "Upgrade mod_php; avoid PHP include-style subrequests via virtual()/SSI while another PHP script is active; prefer PHP-FPM."
		f.Qualification = "mod_php with SSI and/or virtual() evidence observed — not proven exploitability."
	case hasMod:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"SSI Includes / virtual() application paths not observed"}
		f.Confidence = "LOW"
		f.RequiredAction = "Review application for virtual()/SSI PHP includes; upgrade mod_php to the fixed release."
		f.Qualification = "mod_php hints without observed SSI/virtual() prerequisites."
	case len(ssi) > 0 || len(srcVirtual) > 0:
		f.Status = ConditionPartial
		f.ConfigStatus = ConditionPartial
		f.UnresolvedPrereqs = []string{"mod_php / apache2handler not confirmed"}
		f.Confidence = "LOW"
		f.RequiredAction = "Confirm SAPI; CVE-2026-150630 applies to apache2handler only."
		f.Qualification = "SSI/virtual evidence without confirmed mod_php."
	default:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"mod_php not confirmed", "SSI/virtual() not observed"}
		f.Confidence = "LOW"
		f.RequiredAction = "Complete inventory; missing evidence is not safety."
		f.Qualification = "Prerequisites for CVE-2026-150630 unresolved."
	}
	return []ConditionFinding{f}
}

// CVE-2026-151070 — gb18030 connection charset.
func assessMysqlndGB18030(r *Report, meta AdvisoryCVE) []ConditionFinding {
	f := baseFinding(meta)
	f.CoverageLimitations = []string{
		"Server default charset is not queried (no database connections)",
		"PDO_MySQL linked against libmysqlclient uses client-library escaping outside PHP",
		"Observed ini/source charset is not proof of the live connection charset",
	}
	charsetEv := collectCharsetEvidence(r)
	gb := false
	for _, e := range charsetEv {
		f.Evidence = append(f.Evidence, e)
		if strings.Contains(strings.ToLower(e.Detail+e.Snippet), "gb18030") {
			gb = true
		}
	}
	switch {
	case gb:
		f.Status = ConditionObserved
		f.ConfigStatus = ConditionObserved
		f.Confidence = "MEDIUM"
		f.RequiredAction = "Upgrade PHP; until then use utf8mb4 as the connection charset or server-side prepared statements (PDO::ATTR_EMULATE_PREPARES=false / mysqli_prepare)."
		f.Qualification = "gb18030 connection charset indicators observed — not proof of injectable queries."
	case len(charsetEv) > 0:
		f.Status = ConditionNotApplicable
		f.ConfigStatus = ConditionNotApplicable
		f.Confidence = "LOW"
		f.RequiredAction = "Keep connection charset off gb18030; upgrade PHP for defense in depth."
		f.Qualification = "Charset observations present but gb18030 not indicated."
	default:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"MySQL connection charset not observed in php.ini/source within scan coverage"}
		f.Confidence = "LOW"
		f.RequiredAction = "Inventory mysqli/PDO connection charset; missing evidence is not safety when MySQL is used."
		f.Qualification = "No charset evidence; server default could still be gb18030."
	}
	return []ConditionFinding{f}
}

func collectCharsetEvidence(r *Report) []ConditionEvidence {
	var out []ConditionEvidence
	for _, e := range r.Evidence {
		name := strings.ToLower(e.Name)
		detail := strings.ToLower(e.Detail)
		switch e.Type {
		case "configuration_observation":
			if strings.Contains(name, "charset") || strings.Contains(name, "mysqli") || strings.Contains(detail, "gb18030") {
				out = append(out, ConditionEvidence{
					SourceFile: e.Location, Snippet: redactSnippet(e.Detail), Confidence: "MEDIUM",
					Detail: name + "=" + firstIniValueToken(e.Detail), EvidenceType: e.Type,
				})
			}
		case "php_source_mysql_charset":
			out = append(out, ConditionEvidence{
				SourceFile: e.Location, LineNumber: lineFromDetail(e.Detail), Snippet: redactSnippet(e.Detail),
				Confidence: "MEDIUM", Detail: e.Detail, EvidenceType: e.Type,
			})
		}
	}
	return out
}

// CVE-2026-128988 — legacy multibyte locale / shell escaping.
func assessShellLegacyCharset(r *Report, meta AdvisoryCVE) []ConditionFinding {
	f := baseFinding(meta)
	f.CoverageLimitations = []string{
		"Scanner does not attest the locale of /bin/sh at request time",
		"Windows ANSI code page and POSIX LC_* observations may not match the PHP worker",
		"mail() fifth-argument and escapeshell* usage need source evidence",
	}
	localeEv := evidenceByTypes(r, "system_locale", "windows_ansi_codepage")
	srcEv := evidenceByTypes(r, "php_source_mail_extra", "php_source_escapeshell", "php_source_setlocale")
	riskyLocale := false
	for _, e := range localeEv {
		low := strings.ToLower(e.Detail + e.Name)
		f.Evidence = append(f.Evidence, ConditionEvidence{
			SourceFile: e.Location, Snippet: redactSnippet(e.Detail), Confidence: "MEDIUM",
			Detail: e.Detail, EvidenceType: e.Type,
		})
		for _, marker := range []string{"gbk", "gb18030", "big5", "shift_jis", "sjis", "cp932", "cp936", "cp949", "cp950", "euc-tw", "euc_tw"} {
			if strings.Contains(low, marker) {
				riskyLocale = true
			}
		}
		// Windows double-byte code pages
		for _, cp := range []string{"932", "936", "949", "950"} {
			if strings.Contains(low, "codepage="+cp) || strings.Contains(low, "acp="+cp) {
				riskyLocale = true
			}
		}
	}
	for _, e := range srcEv {
		f.Evidence = append(f.Evidence, ConditionEvidence{
			SourceFile: e.Location, LineNumber: lineFromDetail(e.Detail), Snippet: redactSnippet(e.Detail),
			Confidence: "MEDIUM", Detail: e.Type, EvidenceType: e.Type,
		})
	}
	switch {
	case riskyLocale && len(srcEv) > 0:
		f.Status = ConditionObserved
		f.ConfigStatus = ConditionObserved
		f.Confidence = "MEDIUM"
		f.RequiredAction = "Upgrade PHP; use C/UTF-8 LC_CTYPE for PHP and the shell environment; avoid request-controlled mail() additional_parameters; prefer non-shell process APIs."
		f.Qualification = "Legacy multibyte locale/code-page indicators and shell-escaping call sites observed."
	case riskyLocale || len(srcEv) > 0:
		f.Status = ConditionPartial
		f.ConfigStatus = ConditionPartial
		f.Confidence = "LOW"
		f.UnresolvedPrereqs = []string{"Both legacy locale and shell-escaping call sites not fully corroborated"}
		f.RequiredAction = "Upgrade PHP; align PHP and shell locales to C/UTF-8; review mail()/escapeshell* usage."
		f.Qualification = "Partial prerequisites for CVE-2026-128988 observed."
	case len(localeEv) > 0:
		f.Status = ConditionNotApplicable
		f.ConfigStatus = ConditionNotApplicable
		f.Confidence = "LOW"
		f.RequiredAction = "Keep C/UTF-8 locales; upgrade PHP for defense in depth."
		f.Qualification = "Locale observations present without demonstrated legacy multibyte risk markers."
	default:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"system locale / ANSI code page not observed", "shell-escaping source paths not scanned or not found"}
		f.Confidence = "LOW"
		f.RequiredAction = "Inventory locales and shell-escaping call sites; missing evidence is not safety."
		f.Qualification = "Prerequisites for CVE-2026-128988 unresolved."
	}
	return []ConditionFinding{f}
}

// CVE-2026-150691 — OPcache JIT enabled with shared memory.
func assessOpcacheJIT(r *Report, meta AdvisoryCVE) []ConditionFinding {
	f := baseFinding(meta)
	f.CoverageLimitations = []string{
		"opcache.jit defaults differ by PHP version (disabled by default; 8.5+ may use opcache.jit=disable)",
		"Shared OPcache across FPM/Apache workers is assumed when those SAPIs are hinted — not proven",
		"Observed ini text is OBSERVED≠EFFECTIVE",
	}
	jitEv := []ConditionEvidence{}
	jitOn := false
	bufferOn := false
	for _, e := range r.Evidence {
		if e.Type != "configuration_observation" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(e.Name))
		val := strings.ToLower(firstIniValueToken(e.Detail))
		if name == "opcache.jit" || name == "opcache.jit_buffer_size" {
			ce := ConditionEvidence{
				SourceFile: e.Location, Snippet: redactSnippet(e.Name + "=" + firstIniValueToken(e.Detail)),
				Confidence: "MEDIUM", Detail: e.Name + "=" + firstIniValueToken(e.Detail), EvidenceType: e.Type,
			}
			jitEv = append(jitEv, ce)
			if name == "opcache.jit" && val != "" && val != "0" && val != "disable" && val != "off" && val != "false" {
				jitOn = true
			}
			if name == "opcache.jit_buffer_size" && val != "" && val != "0" && val != "0m" && val != "0mb" {
				bufferOn = true
			}
		}
	}
	f.Evidence = jitEv
	sharedHint := hostHasModPHP(r) || len(evidenceByTypes(r, "php_fpm_pool_config", "nginx_php_handler_config")) > 0

	switch {
	case jitOn || bufferOn:
		f.Status = ConditionObserved
		f.ConfigStatus = ConditionObserved
		f.Confidence = "MEDIUM"
		if !sharedHint {
			f.UnresolvedPrereqs = []string{"shared OPcache multi-process SAPI not confirmed"}
			f.Status = ConditionPartial
			f.ConfigStatus = ConditionPartial
		}
		f.RequiredAction = "Upgrade PHP; until then disable JIT (opcache.jit=disable or opcache.jit_buffer_size=0) and restart workers. opcache_reset() may be insufficient with preloading."
		f.Qualification = "JIT-related configuration observed; exploitation still requires process termination during compilation."
	case len(jitEv) > 0:
		f.Status = ConditionNotApplicable
		f.ConfigStatus = ConditionNotApplicable
		f.Confidence = "MEDIUM"
		f.RequiredAction = "Keep JIT disabled; upgrade PHP for defense in depth."
		f.Qualification = "OPcache JIT settings observed as disabled/zero."
	default:
		f.Status = ConditionPrerequisitesMissing
		f.ConfigStatus = ConditionPrerequisitesMissing
		f.UnresolvedPrereqs = []string{"opcache.jit / opcache.jit_buffer_size not observed in inspected configuration"}
		f.Confidence = "LOW"
		f.RequiredAction = "Inspect opcache settings for each SAPI; JIT is off by default but may be enabled in fragments not scanned."
		f.Qualification = "JIT prerequisites unresolved; default-off is not proven for every pool."
	}
	return []ConditionFinding{f}
}

func lineFromDetail(detail string) int {
	// Prefer explicit line=N annotation from source analysis.
	for _, part := range strings.Split(detail, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "line=") {
			var n int
			_, _ = fmtSscanf(part[5:], &n)
			return n
		}
	}
	return 0
}

func fmtSscanf(s string, n *int) (int, error) {
	s = strings.TrimSpace(s)
	v := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + int(c-'0')
	}
	*n = v
	if v == 0 && (s == "" || s[0] != '0') {
		return 0, nil
	}
	return 1, nil
}
