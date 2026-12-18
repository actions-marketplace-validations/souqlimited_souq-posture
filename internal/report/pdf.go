package report

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"

	"github.com/souqlimited/souq-posture/internal/model"
)

type pdfLine struct {
	text    string
	heading bool
}

type pdfDoc struct {
	pages [][]pdfLine
}

const (
	pdfPageLines = 44
	pdfNormalW   = 96
	pdfHeadingW  = 74
)

func (d *pdfDoc) add(text string, heading bool) {
	text = asciiText(text)
	width := pdfNormalW
	if heading {
		width = pdfHeadingW
	}
	wrapped := wrapText(text, width)
	if heading && len(d.pages[len(d.pages)-1]) > 0 {
		d.newPageIfNeeded(1)
		d.pages[len(d.pages)-1] = append(d.pages[len(d.pages)-1], pdfLine{text: ""})
	}
	for _, w := range wrapped {
		d.newPageIfNeeded(1)
		d.pages[len(d.pages)-1] = append(d.pages[len(d.pages)-1], pdfLine{text: w, heading: heading})
	}
}

func (d *pdfDoc) newPageIfNeeded(n int) {
	if len(d.pages[len(d.pages)-1])+n > pdfPageLines {
		d.pages = append(d.pages, []pdfLine{})
	}
}

func asciiText(s string) string {
	repl := strings.NewReplacer(
		"—", "-", "–", "-", "’", "'", "‘", "'", "“", "\"", "”", "\"",
		"•", "*", "…", "...", "→", "->", "·", "-", "\t", "  ",
	)
	s = repl.Replace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		default:
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}

func wrapText(s string, width int) []string {
	if s == "" {
		return []string{""}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		for len(w) > width {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			out = append(out, w[:width])
			w = w[width:]
		}
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			out = append(out, cur)
			cur = w
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func RenderPDF(v View) ([]byte, error) {
	r := v.Report
	d := &pdfDoc{pages: [][]pdfLine{{}}}
	d.add(v.Brand+" - Security Posture Report", true)
	d.add(fmt.Sprintf("Overall grade: %s - %s", r.Summary.Grade, v.GradeDescription), false)
	d.add(fmt.Sprintf("Scan ID: %s | Generated: %s | Tool: %s %s | Ruleset: %s", r.Meta.ScanID, v.GeneratedAt.Format("2006-01-02 15:04 UTC"), r.Meta.Tool, r.Meta.Version, r.Meta.RulesetVersion), false)
	d.add(fmt.Sprintf("Organisation: %s | Scope: %s", r.Meta.Organisation, r.Meta.ScopeDescription), false)
	d.add(fmt.Sprintf("Authorised by: %s | Reference: %s | Mode: %s", fallback(r.Meta.AuthorisedBy, "Not recorded"), fallback(r.Meta.AuthorisationRef, "Not recorded"), modeLabel(r.Meta.Offline)), false)

	d.add("Executive summary", true)
	d.add(fmt.Sprintf("Critical: %d | High: %d | Medium: %d | Low: %d | Info: %d | Total: %d", r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Total), false)
	if len(v.Top) > 0 {
		d.add("Top findings", true)
		for i, f := range v.Top {
			d.add(fmt.Sprintf("%d. [%s] %s (%s) - %s", i+1, f.Severity.Label(), f.Title, f.Category, f.Remediation), false)
		}
	}
	d.add("What to fix this week", true)
	any := false
	for _, f := range r.Findings {
		if f.Severity.Rank() >= model.SeverityHigh.Rank() {
			d.add(fmt.Sprintf("- %s on %s: %s", f.Title, f.Asset, f.Remediation), false)
			any = true
		}
	}
	if !any {
		d.add("No critical or high findings were identified in this scan.", false)
	}

	d.add("Scope and method", true)
	d.add(fmt.Sprintf("Targets: %s. Passive, read-only checks. Offline: %t.", r.Meta.ScopeDescription, r.Meta.Offline), false)
	if len(r.Meta.Limitations) > 0 {
		d.add("Limitations:", false)
		for _, l := range r.Meta.Limitations {
			d.add("- "+l, false)
		}
	}

	d.add("Findings", true)
	if len(r.Findings) == 0 {
		d.add("No findings were recorded for the checks in this scan.", false)
	}
	for _, f := range r.Findings {
		d.add(fmt.Sprintf("[%s] %s (%s)", f.Severity.Label(), f.Title, f.ID), true)
		d.add(fmt.Sprintf("Category: %s | Confidence: %s | Asset: %s", f.Category, f.Confidence, f.Asset), false)
		d.add("Evidence: "+f.Evidence, false)
		if f.WhyItMatters != "" {
			d.add("Why it matters: "+f.WhyItMatters, false)
		}
		d.add("Remediation: "+f.Remediation, false)
		if len(f.ControlMappings) > 0 {
			d.add("Controls: "+strings.Join(f.ControlMappings, "; "), false)
		}
	}

	d.add("Remediation plan", true)
	bands := []struct {
		title string
		rank  int
	}{
		{"Now - critical and high", model.SeverityHigh.Rank()},
		{"30 days - medium", model.SeverityMedium.Rank()},
		{"90 days - low and hygiene", model.SeverityLow.Rank()},
	}
	for _, band := range bands {
		d.add(band.title, true)
		found := false
		seen := map[string]bool{}
		for _, f := range r.Findings {
			if band.rank == model.SeverityHigh.Rank() && f.Severity.Rank() < model.SeverityHigh.Rank() {
				continue
			}
			if band.rank != model.SeverityHigh.Rank() && f.Severity.Rank() != band.rank {
				continue
			}
			key := f.ID + "|" + f.Remediation
			if seen[key] {
				continue
			}
			seen[key] = true
			d.add(fmt.Sprintf("- %s (%s): %s", f.Title, f.Asset, f.Remediation), false)
			found = true
		}
		if !found {
			d.add("Nothing in this band.", false)
		}
	}

	d.add("Compliance mapping", true)
	if len(v.Controls) == 0 {
		d.add("No controls were mapped.", false)
	}
	for _, c := range v.Controls {
		d.add(fmt.Sprintf("- %s (%d findings)", c.Control, c.Count), false)
	}
	d.add("This is a mapping to recognised control language, not an audit, certification or legal opinion.", false)

	d.add("Incident reporting quick reference", true)
	for _, q := range v.QuickReference {
		d.add(fmt.Sprintf("- %s (%s): %s", q.Authority, q.Window, q.Note), false)
	}

	if len(r.Dependencies) > 0 {
		d.add("Dependencies", true)
		for _, dep := range r.Dependencies {
			d.add(fmt.Sprintf("- %s %s (%s, %s)", dep.Name, dep.Version, dep.Ecosystem, dep.File), false)
		}
	}

	d.add("Evidence appendix", true)
	d.add(fmt.Sprintf("Scan ID: %s | Tool: %s %s | Ruleset: %s", r.Meta.ScanID, r.Meta.Tool, r.Meta.Version, r.Meta.RulesetVersion), false)
	d.add(fmt.Sprintf("Started: %s | Finished: %s | Passive: %t", r.Meta.StartedAt.Format("2006-01-02T15:04:05Z"), r.Meta.FinishedAt.Format("2006-01-02T15:04:05Z"), r.Meta.Passive), false)
	if len(r.Meta.Exclusions) > 0 {
		d.add("Exclusions: "+strings.Join(r.Meta.Exclusions, ", "), false)
	}
	d.add("This report is an automated, read-only posture assessment. It is not a penetration test, audit or certification. Only scan systems you own or have written permission to assess.", false)

	return d.bytes(), nil
}

func fallback(v, f string) string {
	if strings.TrimSpace(v) == "" {
		return f
	}
	return v
}

func (d *pdfDoc) bytes() []byte {
	nPages := len(d.pages)
	totalObjs := 4 + 2*nPages
	pageObj := func(i int) int { return 5 + 2*i }
	contentObj := func(i int) int { return 6 + 2*i }

	contents := make([][]byte, nPages)
	for i, lines := range d.pages {
		var cb bytes.Buffer
		y := 790.0
		for _, line := range lines {
			if line.heading {
				y -= 6
			}
			if y < 48 {
				break
			}
			font := "F1"
			size := "10"
			if line.heading {
				font = "F2"
				size = "12"
			}
			fmt.Fprintf(&cb, "BT /%s %s Tf 48 %.1f Td (%s) Tj ET\n", font, size, y, pdfEscape(line.text))
			if line.heading {
				y -= 18
			} else {
				y -= 12.5
			}
		}
		contents[i] = cb.Bytes()
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, totalObjs+1)
	writeObj := func(n int, body string) {
		offsets[n] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	kids := make([]string, 0, nPages)
	for i := 0; i < nPages; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", pageObj(i)))
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), nPages))
	writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	for i := 0; i < nPages; i++ {
		writeObj(pageObj(i), fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", contentObj(i)))
		writeObj(contentObj(i), fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(contents[i]), string(contents[i])))
	}
	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", totalObjs+1)
	for i := 1; i <= totalObjs; i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs+1, xrefOffset)
	return out.Bytes()
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}
