package audit

import (
	"fmt"
	"strings"
	"time"
)

// Condition status vocabulary — never EXPLOITABLE or SAFE.
const (
	ConditionObserved             = "CONDITION_OBSERVED"
	ConditionPartial              = "CONDITION_PARTIAL"
	ConditionPrerequisitesMissing = "PREREQUISITES_UNRESOLVED"
	ConditionNotApplicable        = "NOT_APPLICABLE"
	ConditionNotAssessed          = "NOT_ASSESSED"
)

// ConditionEvidence is a single path-attributed observation for a CVE condition.
type ConditionEvidence struct {
	SourceFile   string `json:"source_file,omitempty"`
	LineNumber   int    `json:"line_number,omitempty"`
	Snippet      string `json:"snippet,omitempty"` // redacted
	Confidence   string `json:"confidence,omitempty"`
	Detail       string `json:"detail,omitempty"`
	InstallKey   string `json:"install_key,omitempty"`
	EvidenceType string `json:"evidence_type,omitempty"`
}

// ConditionFinding is a CVE-specific configuration-condition assessment.
// Separates version, config, exposure, and remediation axes.
type ConditionFinding struct {
	CVE                   string              `json:"cve"`
	GHSA                  string              `json:"ghsa,omitempty"`
	Title                 string              `json:"title"`
	Component             string              `json:"component,omitempty"`
	InstallKey            string              `json:"install_key,omitempty"`
	Status                string              `json:"status"`
	VersionStatus         string              `json:"version_status,omitempty"`
	ConfigStatus          string              `json:"config_status,omitempty"`
	ExposureStatus        string              `json:"exposure_status,omitempty"`
	RemediationPriority   string              `json:"remediation_priority,omitempty"`
	RemediationDueUTC     string              `json:"remediation_due_utc,omitempty"`
	Confidence            string              `json:"confidence,omitempty"`
	Evidence              []ConditionEvidence `json:"evidence,omitempty"`
	UnresolvedPrereqs     []string            `json:"unresolved_prerequisites,omitempty"`
	CoverageLimitations   []string            `json:"coverage_limitations,omitempty"`
	RequiredAction        string              `json:"required_action,omitempty"`
	Qualification         string              `json:"qualification,omitempty"`
	AdvisoryURL           string              `json:"advisory_url,omitempty"`
}

type conditionAssessor func(r *Report, meta AdvisoryCVE) []ConditionFinding

var conditionAssessors = map[string]conditionAssessor{}

func registerConditionAssessor(id string, fn conditionAssessor) {
	conditionAssessors[id] = fn
}

func init() {
	registerConditionAssessor("apache_errordocument_uaf", assessApacheErrorDocumentUAF)
	registerConditionAssessor("apache_virtual_ssi", assessApacheVirtualSSI)
	registerConditionAssessor("mysqlnd_gb18030", assessMysqlndGB18030)
	registerConditionAssessor("shell_legacy_charset", assessShellLegacyCharset)
	registerConditionAssessor("opcache_jit", assessOpcacheJIT)
}

// EvaluateConditionFindings runs registered CVE condition assessors after version posture.
func EvaluateConditionFindings(r *Report) {
	if r == nil {
		return
	}
	r.ConditionFindings = nil
	exposure := normalizeExposure(r.OperatorExposure)
	policy := normalizeRemediationPolicy(r.RemediationPolicy)
	r.OperatorExposure = exposure
	r.RemediationPolicy = policy

	for _, meta := range ConditionAwareCVEs() {
		fn := conditionAssessors[meta.ConditionID]
		if fn == nil {
			continue
		}
		findings := fn(r, meta)
		for i := range findings {
			applyVersionAxis(&findings[i], r)
			findings[i].ExposureStatus = exposure
			applyRemediationPolicy(&findings[i], exposure, policy, r.GeneratedUTC)
			if findings[i].AdvisoryURL == "" && meta.GHSA != "" {
				findings[i].AdvisoryURL = "https://github.com/php/php-src/security/advisories/" + meta.GHSA
			}
			r.ConditionFindings = append(r.ConditionFindings, findings[i])
		}
	}
	if len(r.ConditionFindings) > 0 {
		r.AddCheck("cve_condition_assessment", "APPLIED",
			fmt.Sprintf("Assessed %d configuration-condition finding(s) for Dec 2026 critical CVEs; observed conditions are not proven exploitability; missing evidence is not safety", len(r.ConditionFindings)))
	} else {
		r.AddCheck("cve_condition_assessment", "APPLIED",
			"No configuration-condition findings emitted; prerequisites unresolved or not applicable within scan coverage — not proof of safety")
	}
}

func applyVersionAxis(f *ConditionFinding, r *Report) {
	// Prefer install-correlated version; else host-level worst comparable.
	status := ""
	for _, a := range r.PatchAssessments {
		if f.InstallKey != "" && a.InstallKey != "" && a.InstallKey != f.InstallKey {
			continue
		}
		if a.Status == "BELOW_UPSTREAM_FIX" || a.Status == "LEGACY_VENDOR_VERIFICATION_REQUIRED" {
			status = a.Status
			break
		}
		if status == "" {
			status = a.Status
		}
	}
	if status == "" {
		status = "NOT_ASSESSED"
	}
	f.VersionStatus = status
}

func normalizeExposure(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "external":
		return "external"
	case "internal":
		return "internal"
	default:
		return "unknown"
	}
}

func normalizeRemediationPolicy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "24h", "24":
		return "24h"
	case "72h", "72":
		return "72h"
	case "off", "none":
		return "off"
	default:
		return "auto"
	}
}

func applyRemediationPolicy(f *ConditionFinding, exposure, policy string, generated time.Time) {
	effective := policy
	if policy == "auto" {
		switch exposure {
		case "external":
			effective = "24h"
		case "internal":
			effective = "72h"
		default:
			effective = "off"
		}
	}
	// Version-below or observed/partial conditions escalate remediation urgency.
	needsPatch := f.VersionStatus == "BELOW_UPSTREAM_FIX" || f.VersionStatus == "LEGACY_VENDOR_VERIFICATION_REQUIRED"
	needsConfig := f.Status == ConditionObserved || f.Status == ConditionPartial
	if !needsPatch && !needsConfig {
		f.RemediationPriority = "REVIEW"
		return
	}
	switch effective {
	case "24h":
		f.RemediationPriority = "CRITICAL_24H"
		if !generated.IsZero() {
			f.RemediationDueUTC = generated.UTC().Add(24 * time.Hour).Format(time.RFC3339)
		}
	case "72h":
		f.RemediationPriority = "HIGH_72H"
		if !generated.IsZero() {
			f.RemediationDueUTC = generated.UTC().Add(72 * time.Hour).Format(time.RFC3339)
		}
	default:
		if needsPatch {
			f.RemediationPriority = "CRITICAL"
		} else {
			f.RemediationPriority = "REVIEW"
		}
	}
}

func hostHasModPHP(r *Report) bool {
	for _, e := range r.Evidence {
		switch e.Type {
		case "apache_mod_php_module", "apache_php_module_config", "apache_php_handler_config":
			return true
		}
		if e.Type == "apache_vhost_config" && strings.Contains(strings.ToLower(e.Detail+e.Name), "mod_php") {
			return true
		}
		if strings.Contains(strings.ToLower(e.Detail), "php_module") || strings.Contains(strings.ToLower(e.Name), "libphp") {
			return true
		}
	}
	return false
}

func evidenceByTypes(r *Report, types ...string) []Evidence {
	want := map[string]bool{}
	for _, t := range types {
		want[t] = true
	}
	var out []Evidence
	for _, e := range r.Evidence {
		if want[e.Type] {
			out = append(out, e)
		}
	}
	return out
}

func redactSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	lower := strings.ToLower(s)
	for _, key := range []string{"password", "passwd", "secret", "api_key", "apikey", "token", "credential"} {
		if strings.Contains(lower, key) {
			return "[redacted]"
		}
	}
	return s
}
