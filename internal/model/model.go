package model

import (
	"sort"
	"strings"
	"time"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

func (s Severity) Label() string {
	switch s {
	case SeverityCritical:
		return "Critical"
	case SeverityHigh:
		return "High"
	case SeverityMedium:
		return "Medium"
	case SeverityLow:
		return "Low"
	default:
		return "Info"
	}
}

type Finding struct {
	ID              string    `json:"id"`
	Title           string    `json:"title"`
	Category        string    `json:"category"`
	Severity        Severity  `json:"severity"`
	Confidence      string    `json:"confidence"`
	Asset           string    `json:"asset"`
	Evidence        string    `json:"evidence"`
	Description     string    `json:"description,omitempty"`
	WhyItMatters    string    `json:"why_it_matters,omitempty"`
	Remediation     string    `json:"remediation"`
	Effort          string    `json:"effort,omitempty"`
	Owner           string    `json:"owner,omitempty"`
	References      []string  `json:"references,omitempty"`
	ControlMappings []string  `json:"control_mappings,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	Status          string    `json:"status"`
}

type Dependency struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file"`
}

type ScanMeta struct {
	Tool             string            `json:"tool"`
	Version          string            `json:"version"`
	RulesetVersion   string            `json:"ruleset_version"`
	ScanID           string            `json:"scan_id"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	Organisation     string            `json:"organisation"`
	Brand            string            `json:"brand"`
	ScopeDescription string            `json:"scope_description"`
	AuthorisedBy     string            `json:"authorised_by,omitempty"`
	AuthorisationRef string            `json:"authorisation_ref,omitempty"`
	Targets          []string          `json:"targets"`
	Exclusions       []string          `json:"exclusions,omitempty"`
	Limitations      []string          `json:"limitations,omitempty"`
	Offline          bool              `json:"offline"`
	Passive          bool              `json:"passive"`
	ToolVersions     map[string]string `json:"tool_versions,omitempty"`
}

type Summary struct {
	Total      int            `json:"total"`
	Critical   int            `json:"critical"`
	High       int            `json:"high"`
	Medium     int            `json:"medium"`
	Low        int            `json:"low"`
	Info       int            `json:"info"`
	Grade      string         `json:"grade"`
	Categories map[string]int `json:"categories"`
	Top        []Finding      `json:"top_findings,omitempty"`
}

type Report struct {
	Meta         ScanMeta     `json:"meta"`
	Findings     []Finding    `json:"findings"`
	Summary      Summary      `json:"summary"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// Summarize recomputes the summary counts, grade and top findings.
func (r *Report) Summarize() {
	s := Summary{Categories: map[string]int{}}
	sorted := make([]Finding, len(r.Findings))
	copy(sorted, r.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Severity.Rank() != sorted[j].Severity.Rank() {
			return sorted[i].Severity.Rank() > sorted[j].Severity.Rank()
		}
		if sorted[i].Category != sorted[j].Category {
			return sorted[i].Category < sorted[j].Category
		}
		return sorted[i].ID < sorted[j].ID
	})
	for _, f := range sorted {
		s.Total++
		s.Categories[f.Category]++
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		default:
			s.Info++
		}
		if len(s.Top) < 5 && f.Severity.Rank() >= SeverityMedium.Rank() {
			s.Top = append(s.Top, f)
		}
	}
	s.Grade = GradeFor(s.Critical, s.High, s.Medium, s.Low)
	r.Summary = s
}

func GradeFor(critical, high, medium, low int) string {
	switch {
	case critical >= 3 || (critical >= 1 && high >= 5):
		return "F"
	case critical >= 1 || high >= 5:
		return "D"
	case high >= 1 || medium >= 6:
		return "C"
	case medium >= 1 || low >= 3:
		return "B"
	default:
		return "A"
	}
}

func GradeDescription(grade string) string {
	switch grade {
	case "A":
		return "Low exposure. Keep monitoring and fix any low findings."
	case "B":
		return "Moderate exposure. Fix the medium and low findings in the next 30 days."
	case "C":
		return "Elevated exposure. Prioritise high and medium findings immediately."
	case "D":
		return "Severe exposure. Fix critical and high findings before further exposure."
	default:
		return "Critical exposure. Treat as an active security incident and remediate now."
	}
}

func TopFindings(findings []Finding, limit int) []Finding {
	sorted := make([]Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Severity.Rank() != sorted[j].Severity.Rank() {
			return sorted[i].Severity.Rank() > sorted[j].Severity.Rank()
		}
		return sorted[i].ID < sorted[j].ID
	})
	if limit > 0 && len(sorted) > limit {
		sorted = sorted[:limit]
	}
	return sorted
}
