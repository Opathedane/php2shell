package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// End-to-end lab: Dec 17 2026 critical CVEs must surface from realistic
// Apache/ini/source inventory plus below-threshold version comparison.
func TestDec2026CriticalVulnsEndToEndLab(t *testing.T) {
	tmp := t.TempDir()
	conf := filepath.Join(tmp, "conf")
	docroot := filepath.Join(tmp, "www")
	if err := os.MkdirAll(conf, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(docroot, 0755); err != nil {
		t.Fatal(err)
	}

	httpd := `
LoadModule php_module modules/libphp.so
LoadModule include_module modules/mod_include.so
<VirtualHost *:80>
  ServerName vuln.example.local
  DocumentRoot ` + docroot + `
  ErrorDocument 400 /errors/400.php
  ErrorDocument 500 /error.php
  Options +Includes
  AddOutputFilter INCLUDES .shtml
</VirtualHost>
`
	if err := os.WriteFile(filepath.Join(conf, "httpd.conf"), []byte(httpd), 0644); err != nil {
		t.Fatal(err)
	}
	iniJIT := filepath.Join(tmp, "opcache.ini")
	iniMySQL := filepath.Join(tmp, "mysql.ini")
	if err := os.WriteFile(iniJIT, []byte("opcache.enable=1\nopcache.jit=tracing\nopcache.jit_buffer_size=64M\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iniMySQL, []byte("mysqli.default_charset = gb18030\n"), 0644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(docroot, "app.php")
	if err := os.WriteFile(src, []byte("<?php\nvirtual('/footer.php');\nsetlocale(LC_ALL, 'ja_JP.eucJP');\nmail($t,$s,$b,$h,'-f'.$f);\nescapeshellcmd($u);\n"), 0644); err != nil {
		t.Fatal(err)
	}

	r := NewReport("dec2026-lab", "linux", "amd64")
	r.GeneratedUTC = time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	r.OperatorExposure = "external"
	r.RemediationPolicy = "auto"

	ParseApacheConfigForTest(r, conf)
	scanConfigs(r, HostScanOptions{PHPIniPaths: []string{iniJIT, iniMySQL}}, nil)
	scanPHPSourceRoots(r, []string{docroot})
	r.AddEvidence(Evidence{
		Type: "binary_static_version", Name: "php", Version: "8.4.28",
		Source: "static", Location: "/usr/bin/php",
		Interpretation: "STATIC_BINARY_VERSION_NOT_ACTIVE_RUNTIME_ATTESTATION",
	})

	EvaluatePatchPosture(r)

	// Version axis: 8.4.28 is below Dec 17 minimum 8.4.29.
	below := false
	for _, p := range r.PatchAssessments {
		if p.ObservedVersion == "8.4.28" && p.Status == "BELOW_UPSTREAM_FIX" && p.MinimumFixed == "8.4.29" {
			below = true
		}
	}
	if !below {
		t.Fatalf("expected BELOW_UPSTREAM_FIX vs 8.4.29, assessments=%+v", r.PatchAssessments)
	}

	want := map[string]string{
		"CVE-2026-151113": ConditionObserved,            // mod_php + PHP ErrorDocument
		"CVE-2026-150630": ConditionObserved,            // mod_php + SSI and/or virtual()
		"CVE-2026-151070": ConditionObserved,            // gb18030 charset
		"CVE-2026-150691": ConditionObserved,            // JIT enabled
		"CVE-2026-128988": ConditionPartial,             // locale/source shell patterns (partial OK)
	}
	got := map[string]string{}
	for _, f := range r.ConditionFindings {
		got[f.CVE] = f.Status
		if f.CVE == "CVE-2026-151113" {
			if f.VersionStatus != "BELOW_UPSTREAM_FIX" {
				t.Fatalf("151113 version axis: %s", f.VersionStatus)
			}
			if f.RemediationPriority != "CRITICAL_24H" || f.RemediationDueUTC == "" {
				t.Fatalf("151113 remediation: %+v", f)
			}
		}
	}
	for cve, status := range want {
		if got[cve] != status {
			// 150630 may be PARTIAL if SSI/virtual only partially correlated; accept Observed or Partial.
			if cve == "CVE-2026-150630" && (got[cve] == ConditionObserved || got[cve] == ConditionPartial) {
				continue
			}
			if cve == "CVE-2026-150691" && (got[cve] == ConditionObserved || got[cve] == ConditionPartial) {
				continue
			}
			t.Fatalf("CVE %s: want %s got %s (all=%v)", cve, status, got[cve], got)
		}
	}

	html := string(EncodeHTML(r))
	for _, needle := range []string{
		"8.4.29", "Configuration-condition findings",
		"CVE-2026-151113", "CVE-2026-150630", "CVE-2026-151070", "CVE-2026-150691", "CVE-2026-128988",
		"CRITICAL_24H",
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("HTML missing %q", needle)
		}
	}

	rows := BuildFleetRows(r)
	if len(rows) == 0 || rows[0].SchemaVersion != FleetCSVSchemaV4 {
		t.Fatalf("fleet rows: %+v", rows)
	}
	if rows[0].ConditionFindingCount == "0" || !strings.Contains(rows[0].ConditionSummary, "CVE-2026-151113") {
		t.Fatalf("fleet condition columns: %+v", rows[0])
	}

	// Patched version must clear BELOW for Dec minima (conditions may remain).
	r2 := NewReport("dec2026-patched", "linux", "amd64")
	r2.AddEvidence(Evidence{Type: "binary_static_version", Name: "php", Version: "8.4.29", Source: "static", Location: "/usr/bin/php"})
	EvaluatePatchPosture(r2)
	for _, p := range r2.PatchAssessments {
		if p.ObservedVersion == "8.4.29" && p.Status != "AT_OR_ABOVE_UPSTREAM_FIX" {
			t.Fatalf("8.4.29 should be at/above Dec fix: %+v", p)
		}
	}
	d86 := CheckPHPVersion("8.6.0")
	if d86.Status != "BELOW_UPSTREAM_FIX" || d86.MinimumFixed != "8.6.1" {
		t.Fatalf("8.6.0 must be below 8.6.1: %+v", d86)
	}
	d861 := CheckPHPVersion("8.6.1")
	if d861.Status != "AT_OR_ABOVE_UPSTREAM_FIX" {
		t.Fatalf("8.6.1 must clear: %+v", d861)
	}
}

func TestDec2026VersionOnlyAdvisoriesShareMinima(t *testing.T) {
	// Version-only Dec advisories reuse the same Dec minima (no separate condition modules).
	for _, ver := range []string{"8.2.36", "8.3.37", "8.4.28", "8.5.13", "8.6.0"} {
		d := CheckPHPVersion(ver)
		if d.Status != "BELOW_UPSTREAM_FIX" {
			t.Fatalf("%s: %+v", ver, d)
		}
	}
	for _, ver := range []string{"8.2.37", "8.3.38", "8.4.29", "8.5.14", "8.6.1"} {
		d := CheckPHPVersion(ver)
		if d.Status != "AT_OR_ABOVE_UPSTREAM_FIX" {
			t.Fatalf("%s: %+v", ver, d)
		}
	}
	cves := strings.Join(PrimaryReportCVEs(), ",")
	for _, need := range []string{"CVE-2026-109618", "CVE-2026-109619", "CVE-2026-151113", "CVE-2026-150691"} {
		if !strings.Contains(cves, need) {
			t.Fatalf("PrimaryReportCVEs missing %s: %s", need, cves)
		}
	}
}
