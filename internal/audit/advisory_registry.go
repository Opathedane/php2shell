package audit

import (
	"fmt"
	"sort"
	"strings"
)

// PrimaryAdvisoryURL is the php.net security release announcement for the
// current upstream minima (17 Dec 2026).
const PrimaryAdvisoryURL = "https://www.php.net/archive/2026.php#2026-12-17-1"

// PrimaryAdvisoryDate is the date of the current upstream security release wave.
const PrimaryAdvisoryDate = "2026-12-17"

// AdvisoryRulesReviewedUTC is when embedded CVE thresholds and condition
// guidance were last checked against php.net / GHSA pages (offline scanner).
const AdvisoryRulesReviewedUTC = "2026-12-17"

// Legacy aliases kept for existing call sites.
const (
	AdvisoryURL  = PrimaryAdvisoryURL
	AdvisoryDate = PrimaryAdvisoryDate
)

// AdvisoryWave identifies a published PHP security release wave.
type AdvisoryWave struct {
	ID          string
	Date        string
	URL         string
	Description string
	// Fixes maps major.minor → minimum fixed patch for that wave.
	Fixes map[string]int
}

// AdvisoryCVE is a registered CVE with optional GHSA and component metadata.
type AdvisoryCVE struct {
	CVE         string
	GHSA        string
	Title       string
	Component   string // e.g. sapi-apache2handler, ext-mysqlnd
	WaveID      string
	ConditionID string // empty = version-only coverage
	Severity    string // CRITICAL | HIGH | MEDIUM | INFO
}

var advisoryWaves = []AdvisoryWave{
	{
		ID:          "2026-10-21",
		Date:        "2026-10-21",
		URL:         "https://www.php.net/archive/2026.php#2026-10-21-1",
		Description: "CVE-2026-109618 / CVE-2026-109619 upstream fixes",
		Fixes:       map[string]int{"8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12},
	},
	{
		ID:          "2026-12-17",
		Date:        "2026-12-17",
		URL:         PrimaryAdvisoryURL,
		Description: "December 2026 security releases (critical config-sensitive CVEs + version-only advisories)",
		Fixes:       map[string]int{"8.2": 37, "8.3": 38, "8.4": 29, "8.5": 14, "8.6": 1},
	},
}

var registeredCVEs = []AdvisoryCVE{
	// October 2026 primary CVEs (preserved; version minima superseded by Dec 17).
	{CVE: "CVE-2026-109618", GHSA: "GHSA-w8hw-w9fx-j79w", Title: "PHP CGI / multipart related RCE (Oct 2026)", Component: "php-src", WaveID: "2026-10-21", Severity: "CRITICAL"},
	{CVE: "CVE-2026-109619", GHSA: "GHSA-6wmf-4rv5-p3rp", Title: "PHP session upload progress related RCE (Oct 2026)", Component: "php-src", WaveID: "2026-10-21", Severity: "CRITICAL"},
	{CVE: "CVE-2026-115560", Title: "Session upload progress serialize_handler vector (informational)", Component: "ext-session", WaveID: "2026-10-23", ConditionID: "session_upload_115560", Severity: "INFO"},

	// December 2026 critical condition-aware CVEs.
	{CVE: "CVE-2026-151113", GHSA: "GHSA-6mvj-rw88-vq2q", Title: "Apache internal redirect use-after-free", Component: "sapi-apache2handler", WaveID: "2026-12-17", ConditionID: "apache_errordocument_uaf", Severity: "CRITICAL"},
	{CVE: "CVE-2026-150630", GHSA: "GHSA-q3c8-9r63-7m6r", Title: "Apache included script memory corruption", Component: "sapi-apache2handler", WaveID: "2026-12-17", ConditionID: "apache_virtual_ssi", Severity: "CRITICAL"},
	{CVE: "CVE-2026-151070", GHSA: "GHSA-2pc2-jj6q-5rph", Title: "MySQLnd gb18030 SQL injection", Component: "ext-mysqlnd", WaveID: "2026-12-17", ConditionID: "mysqlnd_gb18030", Severity: "CRITICAL"},
	{CVE: "CVE-2026-128988", GHSA: "GHSA-8w5p-3fr7-83xp", Title: "Legacy charset shell command injection", Component: "ext-standard", WaveID: "2026-12-17", ConditionID: "shell_legacy_charset", Severity: "CRITICAL"},
	{CVE: "CVE-2026-150691", GHSA: "GHSA-72xx-jh52-448m", Title: "OPcache JIT memory corruption", Component: "ext-opcache", WaveID: "2026-12-17", ConditionID: "opcache_jit", Severity: "CRITICAL"},

	// December 2026 version-only coverage (same fixed versions).
	{CVE: "CVE-2024-8928", GHSA: "GHSA-626f-5vcj-8h2p", Title: "Temporary files from aborted requests can fill disk", Component: "php-src", WaveID: "2026-12-17", Severity: "HIGH"},
	{CVE: "CVE-2026-150739", GHSA: "GHSA-2cjx-4p9f-p5vq", Title: "DateTimeZone::getTransitions unbounded loop DoS", Component: "ext-date", WaveID: "2026-12-17", Severity: "HIGH"},
	{CVE: "CVE-2026-150185", GHSA: "GHSA-m3cg-vcm6-v2vc", Title: "Stale multibyte state in shell escaping (ZTS hang)", Component: "ext-standard", WaveID: "2026-12-17", Severity: "HIGH"},
	{CVE: "CVE-2026-150690", GHSA: "GHSA-846w-7xwm-8x7c", Title: "OPcache shared cache type confusion", Component: "ext-opcache", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-151083", GHSA: "GHSA-588p-2r25-9crr", Title: "Mysqlnd over-reads in greeting/column packets", Component: "ext-mysqlnd", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-150387", GHSA: "GHSA-q8fm-p8fx-h6r6", Title: "PHP-FPM sample status page XSS", Component: "sapi-fpm", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-150728", GHSA: "GHSA-8mvj-9vcm-2r68", Title: "Session files handler path existence leak", Component: "ext-session", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-151055", GHSA: "GHSA-m3cq-rxj5-32q9", Title: "SOAP WSDL self-referential schema crash", Component: "ext-soap", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-151056", GHSA: "GHSA-2j6r-mvv5-p6pf", Title: "SOAP WSDL schema group depth DoS", Component: "ext-soap", WaveID: "2026-12-17", Severity: "MEDIUM"},
	{CVE: "CVE-2026-151112", GHSA: "GHSA-jh9v-8282-q3w8", Title: "PDO Firebird BLOB uninitialized memory", Component: "ext-pdo_firebird", WaveID: "2026-12-17", Severity: "MEDIUM"},
}

// CurrentOfficialFixes returns the highest minimum fixed patch per branch across
// all registered waves (Dec 2026 supersedes Oct 2026 for version comparison).
func CurrentOfficialFixes() map[string]int {
	out := map[string]int{}
	for _, w := range advisoryWaves {
		for branch, patch := range w.Fixes {
			if cur, ok := out[branch]; !ok || patch > cur {
				out[branch] = patch
			}
		}
	}
	return out
}

// OfficialFixThresholdsSummary lists embedded upstream fix thresholds for display.
func OfficialFixThresholdsSummary() string {
	fixes := CurrentOfficialFixes()
	order := []string{"8.6", "8.5", "8.4", "8.3", "8.2"}
	parts := make([]string, 0, len(order))
	for _, b := range order {
		if p, ok := fixes[b]; ok {
			parts = append(parts, fmt.Sprintf("%s.%d", b, p))
		}
	}
	return strings.Join(parts, " / ") + " (upstream; vendor backports require separate verification)"
}

// OfficialFixThresholdsList returns a short "8.2.37, 8.3.38, ..." list for coverage checks.
func OfficialFixThresholdsList() string {
	fixes := CurrentOfficialFixes()
	order := []string{"8.2", "8.3", "8.4", "8.5", "8.6"}
	parts := make([]string, 0, len(order))
	for _, b := range order {
		if p, ok := fixes[b]; ok {
			parts = append(parts, fmt.Sprintf("%s.%d", b, p))
		}
	}
	return strings.Join(parts, ", ")
}

// PrimaryReportCVEs returns CVE IDs attached to new reports (primary assessment set).
func PrimaryReportCVEs() []string {
	seen := map[string]bool{}
	var out []string
	// Lead with Oct primaries, then Dec criticals.
	prefer := []string{
		"CVE-2026-109618", "CVE-2026-109619",
		"CVE-2026-151113", "CVE-2026-150630", "CVE-2026-151070", "CVE-2026-128988", "CVE-2026-150691",
	}
	for _, c := range prefer {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// RegisteredCVEs returns a copy of the advisory CVE registry.
func RegisteredCVEs() []AdvisoryCVE {
	out := make([]AdvisoryCVE, len(registeredCVEs))
	copy(out, registeredCVEs)
	return out
}

// ConditionAwareCVEs returns Dec 2026 criticals that have condition assessors.
func ConditionAwareCVEs() []AdvisoryCVE {
	var out []AdvisoryCVE
	for _, c := range registeredCVEs {
		if c.ConditionID != "" && c.Severity == "CRITICAL" && c.WaveID == "2026-12-17" {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}

// LookupCVE returns registry metadata for a CVE ID.
func LookupCVE(id string) (AdvisoryCVE, bool) {
	id = strings.TrimSpace(id)
	for _, c := range registeredCVEs {
		if c.CVE == id {
			return c, true
		}
	}
	return AdvisoryCVE{}, false
}
