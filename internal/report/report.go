package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/souqlimited/souq-posture/internal/model"
)

type ControlCount struct {
	Control string
	Count   int
}

type CategoryScore struct {
	Category string
	Count    int
}

type View struct {
	Report           *model.Report
	Brand            string
	GeneratedAt      time.Time
	GradeDescription string
	Top              []model.Finding
	Categories       []CategoryScore
	Controls         []ControlCount
	QuickReference   []QuickRef
}

type QuickRef struct {
	Authority string
	Window    string
	Note      string
}

func NewView(r *model.Report, brand string) View {
	if brand == "" {
		brand = r.Meta.Brand
	}
	if brand == "" {
		brand = r.Meta.Organisation
	}
	if brand == "" {
		brand = "Souq Posture"
	}
	r.Summarize()
	cats := []CategoryScore{}
	for cat, count := range r.Summary.Categories {
		cats = append(cats, CategoryScore{Category: cat, Count: count})
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].Count != cats[j].Count {
			return cats[i].Count > cats[j].Count
		}
		return cats[i].Category < cats[j].Category
	})
	controlMap := map[string]int{}
	for _, f := range r.Findings {
		for _, c := range f.ControlMappings {
			controlMap[c]++
		}
	}
	controls := make([]ControlCount, 0, len(controlMap))
	for c, n := range controlMap {
		controls = append(controls, ControlCount{Control: c, Count: n})
	}
	sort.Slice(controls, func(i, j int) bool {
		if controls[i].Count != controls[j].Count {
			return controls[i].Count > controls[j].Count
		}
		return controls[i].Control < controls[j].Control
	})
	quick := []QuickRef{
		{"CBN", "24 hours", "Incident reporting expectation for banks and payment service banks under the CBN cybersecurity framework."},
		{"NDPC", "72 hours", "Notify the Nigeria Data Protection Commission from awareness of a qualifying personal data breach (NDPA section 40)."},
		{"Cybercrimes Act", "As required", "Report qualifying incidents; failure to report can attract penalties."},
		{"ngCERT / NPF-NCCC", "As required", "Coordinate national incident response and cybercrime reporting with internal contacts."},
	}
	return View{
		Report:           r,
		Brand:            brand,
		GeneratedAt:      time.Now().UTC(),
		GradeDescription: model.GradeDescription(r.Summary.Grade),
		Top:              model.TopFindings(r.Findings, 5),
		Categories:       cats,
		Controls:         controls,
		QuickReference:   quick,
	}
}

func ParseFormats(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{"html", "pdf", "md", "json"}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	if len(out) == 0 {
		return []string{"html", "pdf", "md", "json"}
	}
	return out
}

func WriteAll(outDir string, r *model.Report, formats []string, brand string) (map[string]string, error) {
	if outDir == "" {
		outDir = "souqposture-report"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	r.Summarize()
	view := NewView(r, brand)
	written := map[string]string{}
	for _, f := range formats {
		var (
			name string
			data []byte
			err  error
		)
		switch f {
		case "html":
			name = "report.html"
			data, err = RenderHTML(view)
		case "pdf":
			name = "report.pdf"
			data, err = RenderPDF(view)
		case "md", "markdown":
			name = "report.md"
			data = RenderMarkdown(view)
		case "json":
			name = "findings.json"
			data, err = RenderJSON(r)
		case "sarif":
			name = "report.sarif"
			data, err = RenderSARIF(r)
		default:
			return written, fmt.Errorf("unsupported format %q", f)
		}
		if err != nil {
			return written, fmt.Errorf("render %s: %w", f, err)
		}
		path := filepath.Join(outDir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return written, fmt.Errorf("write %s: %w", path, err)
		}
		written[f] = path
	}
	if len(r.Dependencies) > 0 {
		if data, err := RenderSBOM(r); err == nil {
			path := filepath.Join(outDir, "sbom.cdx.json")
			if err := os.WriteFile(path, data, 0o644); err == nil {
				written["sbom"] = path
			}
		}
	}
	return written, nil
}

func RenderJSON(r *model.Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

func RenderSBOM(r *model.Report) ([]byte, error) {
	type component struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl,omitempty"`
	}
	comps := make([]component, 0, len(r.Dependencies))
	for _, d := range r.Dependencies {
		purl := ""
		switch d.Ecosystem {
		case "npm":
			purl = "pkg:npm/" + d.Name + "@" + d.Version
		case "Go":
			purl = "pkg:golang/" + d.Name + "@" + d.Version
		case "PyPI":
			purl = "pkg:pypi/" + strings.ToLower(d.Name) + "@" + d.Version
		case "RubyGems":
			purl = "pkg:gem/" + d.Name + "@" + d.Version
		}
		comps = append(comps, component{Type: "library", Name: d.Name, Version: d.Version, PURL: purl})
	}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.4",
		"version":     1,
		"metadata": map[string]any{
			"timestamp": r.Meta.FinishedAt.Format(time.RFC3339),
			"tools":     []map[string]any{{"name": r.Meta.Tool, "version": r.Meta.Version}},
		},
		"components": comps,
	}
	return json.MarshalIndent(doc, "", "  ")
}

func RenderMarkdown(v View) []byte {
	var b bytes.Buffer
	r := v.Report
	fmt.Fprintf(&b, "# %s Security Posture Report\n\n", v.Brand)
	fmt.Fprintf(&b, "**Overall grade: %s** — %s\n\n", r.Summary.Grade, v.GradeDescription)
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Organisation | %s |\n", r.Meta.Organisation)
	fmt.Fprintf(&b, "| Scan ID | %s |\n", r.Meta.ScanID)
	fmt.Fprintf(&b, "| Generated | %s |\n", v.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "| Tool | %s %s |\n", r.Meta.Tool, r.Meta.Version)
	fmt.Fprintf(&b, "| Ruleset | %s |\n", r.Meta.RulesetVersion)
	fmt.Fprintf(&b, "| Scope | %s |\n", escapePipe(r.Meta.ScopeDescription))
	fmt.Fprintf(&b, "| Authorised by | %s |\n", escapePipe(def(r.Meta.AuthorisedBy, "Not recorded")))
	fmt.Fprintf(&b, "| Authorisation reference | %s |\n", escapePipe(def(r.Meta.AuthorisationRef, "Not recorded")))
	fmt.Fprintf(&b, "| Mode | %s |\n\n", modeLabel(r.Meta.Offline))

	fmt.Fprintf(&b, "## Executive summary\n\n")
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | Info | Total |\n|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d |\n\n", r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Total)

	if len(v.Top) > 0 {
		fmt.Fprintf(&b, "### Top findings\n\n")
		for i, f := range v.Top {
			fmt.Fprintf(&b, "%d. **%s** (%s, %s) — %s\n", i+1, f.Title, f.Severity.Label(), f.Category, f.Remediation)
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "### What to do this week\n\n")
	printed := 0
	for _, f := range r.Findings {
		if f.Severity.Rank() >= model.SeverityHigh.Rank() {
			fmt.Fprintf(&b, "- **%s** on `%s`: %s\n", f.Title, f.Asset, f.Remediation)
			printed++
			if printed >= 8 {
				break
			}
		}
	}
	if printed == 0 {
		fmt.Fprintln(&b, "- No critical or high findings were identified in this scan.")
	}
	fmt.Fprintln(&b)

	fmt.Fprintf(&b, "## Scope and method\n\n")
	fmt.Fprintf(&b, "- Targets: %s\n", r.Meta.ScopeDescription)
	fmt.Fprintf(&b, "- Scan type: passive, read-only checks\n")
	fmt.Fprintf(&b, "- Offline: %t\n", r.Meta.Offline)
	if len(r.Meta.Limitations) > 0 {
		fmt.Fprintf(&b, "- Limitations:\n")
		for _, l := range r.Meta.Limitations {
			fmt.Fprintf(&b, "  - %s\n", l)
		}
	}
	if len(r.Meta.ToolVersions) > 0 {
		fmt.Fprintf(&b, "- External tools detected: ")
		keys := make([]string, 0, len(r.Meta.ToolVersions))
		for k := range r.Meta.ToolVersions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := []string{}
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s (%s)", k, r.Meta.ToolVersions[k]))
		}
		fmt.Fprintf(&b, "%s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintln(&b)

	if len(v.Categories) > 0 {
		fmt.Fprintf(&b, "### Findings by category\n\n| Category | Count |\n|---|---:|\n")
		for _, c := range v.Categories {
			fmt.Fprintf(&b, "| %s | %d |\n", c.Category, c.Count)
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "## Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintln(&b, "No findings were recorded for the checks in this scan.")
	} else {
		grouped := map[model.Severity][]model.Finding{}
		for _, f := range r.Findings {
			grouped[f.Severity] = append(grouped[f.Severity], f)
		}
		order := []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo}
		for _, sev := range order {
			list := grouped[sev]
			if len(list) == 0 {
				continue
			}
			fmt.Fprintf(&b, "### %s (%d)\n\n", sev.Label(), len(list))
			for _, f := range list {
				fmt.Fprintf(&b, "#### %s\n\n", f.Title)
				fmt.Fprintf(&b, "- **ID:** `%s`\n- **Category:** %s\n- **Severity:** %s\n- **Confidence:** %s\n- **Asset:** `%s`\n", f.ID, f.Category, f.Severity.Label(), f.Confidence, f.Asset)
				fmt.Fprintf(&b, "- **Evidence:** %s\n", escapePipe(f.Evidence))
				if f.WhyItMatters != "" {
					fmt.Fprintf(&b, "- **Why it matters:** %s\n", f.WhyItMatters)
				}
				fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
				if len(f.References) > 0 {
					fmt.Fprintf(&b, "- **References:** %s\n", strings.Join(f.References, ", "))
				}
				if len(f.ControlMappings) > 0 {
					fmt.Fprintf(&b, "- **Controls:** %s\n", strings.Join(f.ControlMappings, "; "))
				}
				fmt.Fprintln(&b)
			}
		}
	}

	fmt.Fprintf(&b, "## Remediation plan\n\n")
	for _, band := range []struct {
		title string
		min   int
		max   int
	}{
		{"Now (critical and high)", model.SeverityHigh.Rank(), 99},
		{"Next 30 days (medium)", model.SeverityMedium.Rank(), model.SeverityMedium.Rank()},
		{"Next 90 days (low and hygiene)", model.SeverityLow.Rank(), model.SeverityLow.Rank()},
	} {
		fmt.Fprintf(&b, "### %s\n\n", band.title)
		found := false
		seen := map[string]bool{}
		for _, f := range r.Findings {
			rank := f.Severity.Rank()
			if rank < band.min || rank > band.max {
				continue
			}
			key := f.ID + "|" + f.Remediation
			if seen[key] {
				continue
			}
			seen[key] = true
			fmt.Fprintf(&b, "- **%s** (%s): %s\n", f.Title, f.Asset, f.Remediation)
			found = true
		}
		if !found {
			fmt.Fprintln(&b, "Nothing in this band.")
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "## Compliance mapping\n\n")
	if len(v.Controls) == 0 {
		fmt.Fprintln(&b, "No controls were mapped.")
	} else {
		fmt.Fprintf(&b, "| Control | Findings mapped |\n|---|---:|\n")
		for _, c := range v.Controls {
			fmt.Fprintf(&b, "| %s | %d |\n", escapePipe(c.Control), c.Count)
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "This is a mapping to recognised control language, not an audit, certification or legal opinion.\n\n")

	fmt.Fprintf(&b, "## Incident reporting quick reference\n\n")
	fmt.Fprintf(&b, "| Authority | Window | Note |\n|---|---|---|\n")
	for _, q := range v.QuickReference {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", q.Authority, q.Window, q.Note)
	}
	fmt.Fprintln(&b)

	if len(r.Dependencies) > 0 {
		fmt.Fprintf(&b, "## Dependencies\n\n")
		fmt.Fprintf(&b, "| Ecosystem | Package | Version | File |\n|---|---|---|---|\n")
		for _, d := range r.Dependencies {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", d.Ecosystem, d.Name, d.Version, d.File)
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "## Evidence appendix\n\n")
	fmt.Fprintf(&b, "- Tool: %s %s\n- Scan ID: %s\n- Ruleset version: %s\n- Started: %s\n- Finished: %s\n- Passive scan: %t\n", r.Meta.Tool, r.Meta.Version, r.Meta.ScanID, r.Meta.RulesetVersion, r.Meta.StartedAt.Format(time.RFC3339), r.Meta.FinishedAt.Format(time.RFC3339), r.Meta.Passive)
	if len(r.Meta.Exclusions) > 0 {
		fmt.Fprintf(&b, "- Exclusions: %s\n", strings.Join(r.Meta.Exclusions, ", "))
	}
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "> This report is an automated, read-only posture assessment. It is not a penetration test or certification. Unauthorised scanning is prohibited.\n")
	return b.Bytes()
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}

func def(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func modeLabel(offline bool) string {
	if offline {
		return "Offline"
	}
	return "Online"
}
