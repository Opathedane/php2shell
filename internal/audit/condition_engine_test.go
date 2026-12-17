package audit

import (
	"strings"
	"testing"
	"time"
)

func TestConditionApacheErrorDocumentPositive(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.GeneratedUTC = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	r.OperatorExposure = "external"
	r.RemediationPolicy = "auto"
	r.AddEvidence(Evidence{Type: "apache_php_module_config", Name: "php_module", Source: "apache", Location: "/etc/apache2/mods-enabled/php.load", Detail: "php_module", Interpretation: "MOD_PHP"})
	r.AddEvidence(Evidence{Type: "apache_errordocument", Name: "ErrorDocument 400", Source: "apache", Location: "/etc/apache2/sites-enabled/a.conf", Detail: "status=400; target=/err.php", Interpretation: "ERRDOC"})
	r.AddEvidence(Evidence{Type: "binary_static_version", Name: "php", Version: "8.4.28", Source: "static", Location: "/usr/bin/php"})
	EvaluatePatchPosture(r)
	found := false
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-151113" && f.Status == ConditionObserved {
			found = true
			if f.RemediationPriority != "CRITICAL_24H" || f.RemediationDueUTC == "" {
				t.Fatalf("expected 24h remediation for external exposure, got %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("expected CONDITION_OBSERVED for 151113, got %#v", r.ConditionFindings)
	}
}

func TestConditionApacheErrorDocumentNegativeFPM(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.AddEvidence(Evidence{Type: "php_fpm_pool_config", Name: "www", Source: "fpm", Location: "/etc/php/8.4/fpm/pool.d/www.conf", Detail: "listen=127.0.0.1:9000", Interpretation: "FPM"})
	r.AddCheck("apache_configuration", "NOT_APPLICABLE", "no apache")
	EvaluatePatchPosture(r)
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-151113" && f.Status == ConditionObserved {
			t.Fatal("FPM-only host must not observe apache2handler ErrorDocument UAF condition")
		}
	}
}

func TestConditionOpcacheJITPositive(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.AddEvidence(Evidence{Type: "configuration_observation", Name: "opcache.jit", Source: "ini", Location: "/etc/php/8.4/mods-available/opcache.ini", Detail: "tracing; ini_class=scan_dir_fragment", Interpretation: "OBS"})
	r.AddEvidence(Evidence{Type: "configuration_observation", Name: "opcache.jit_buffer_size", Source: "ini", Location: "/etc/php/8.4/mods-available/opcache.ini", Detail: "64M; ini_class=scan_dir_fragment", Interpretation: "OBS"})
	r.AddEvidence(Evidence{Type: "php_fpm_pool_config", Name: "www", Source: "fpm", Location: "/etc/php/8.4/fpm/pool.d/www.conf", Detail: "listen=/run/php/php-fpm.sock", Interpretation: "FPM"})
	EvaluatePatchPosture(r)
	ok := false
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-150691" && (f.Status == ConditionObserved || f.Status == ConditionPartial) {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("expected JIT condition, got %#v", r.ConditionFindings)
	}
}

func TestConditionMysqlGB18030Incomplete(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	EvaluatePatchPosture(r)
	found := false
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-151070" && f.Status == ConditionPrerequisitesMissing {
			found = true
			if len(f.UnresolvedPrereqs) == 0 {
				t.Fatal("expected unresolved prerequisites")
			}
		}
	}
	if !found {
		t.Fatalf("expected unresolved mysql charset condition, got %#v", r.ConditionFindings)
	}
}

func TestConditionGB18030Positive(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.AddEvidence(Evidence{Type: "configuration_observation", Name: "mysqli.default_charset", Source: "ini", Location: "/etc/php.ini", Detail: "gb18030; ini_class=primary", Interpretation: "OBS"})
	EvaluatePatchPosture(r)
	ok := false
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-151070" && f.Status == ConditionObserved {
			ok = true
		}
	}
	if !ok {
		t.Fatal(r.ConditionFindings)
	}
}

func TestRemediationPolicyOff(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.OperatorExposure = "external"
	r.RemediationPolicy = "off"
	r.AddEvidence(Evidence{Type: "apache_php_module_config", Name: "php_module", Source: "apache", Location: "/etc/apache2/mods-enabled/php.load", Detail: "php_module", Interpretation: "MOD_PHP"})
	r.AddEvidence(Evidence{Type: "apache_errordocument", Name: "ErrorDocument 400", Source: "apache", Location: "/etc/apache2/a.conf", Detail: "status=400; target=/e.php", Interpretation: "ERR"})
	r.AddEvidence(Evidence{Type: "binary_static_version", Name: "php", Version: "8.4.20", Source: "static", Location: "/usr/bin/php"})
	EvaluatePatchPosture(r)
	for _, f := range r.ConditionFindings {
		if f.CVE == "CVE-2026-151113" && strings.Contains(f.RemediationPriority, "24H") {
			t.Fatalf("policy off should not set 24H clock, got %s", f.RemediationPriority)
		}
	}
}

func TestFleetCSVV4ConditionColumns(t *testing.T) {
	r := NewReport("host", "linux", "amd64")
	r.OperatorExposure = "internal"
	r.AddEvidence(Evidence{Type: "binary_static_version", Name: "php", Version: "8.4.20", Source: "static", Location: "/usr/bin/php"})
	EvaluatePatchPosture(r)
	rows := BuildFleetRows(r)
	if len(rows) == 0 || rows[0].SchemaVersion != FleetCSVSchemaV4 {
		t.Fatalf("%+v", rows)
	}
	if rows[0].OperatorExposure != "internal" {
		t.Fatal(rows[0].OperatorExposure)
	}
	if rows[0].ConditionFindingCount == "" || rows[0].ConditionFindingCount == "0" && len(r.ConditionFindings) > 0 {
		// count should match
		t.Fatalf("count=%s findings=%d", rows[0].ConditionFindingCount, len(r.ConditionFindings))
	}
}
