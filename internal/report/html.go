package report

import (
	"bytes"
	"html/template"
)

var htmlTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Brand}} Security Posture Report</title>
<style>
:root{--bg:#f5f6f8;--paper:#ffffff;--ink:#15171a;--muted:#5d6470;--line:#e3e6ea;--dark:#11151c;--critical:#b42318;--high:#d92d20;--medium:#b54708;--low:#175cd3;--info:#475467;--accent:#0f766e}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.55;font-size:15px}
header.top{background:var(--dark);color:#fff;padding:28px 0}
.wrap{max-width:1060px;margin:0 auto;padding:0 24px}
.top-row{display:flex;justify-content:space-between;gap:24px;flex-wrap:wrap;align-items:flex-end}
.brand{font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:#aab3c2;margin:0 0 6px}
h1{font-size:30px;line-height:1.15;margin:0;letter-spacing:-.02em}
.top-meta{font-size:12.5px;color:#c6cedb;text-align:right}
main{padding:28px 0 48px}
section{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:24px;margin:0 0 18px}
h2{font-size:19px;margin:0 0 14px;letter-spacing:-.01em}
h3{font-size:15px;margin:20px 0 8px}
p{margin:0 0 12px}
.muted{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin:16px 0 0}
.stat{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#fafbfc}
.stat span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-bottom:4px}
.stat strong{font-size:24px;line-height:1}
.hero{display:grid;grid-template-columns:170px minmax(0,1fr);gap:24px;align-items:center}
.grade{width:140px;height:140px;border-radius:50%;display:grid;place-items:center;background:#eef2f5;border:1px solid var(--line);font-size:56px;font-weight:700;letter-spacing:-.04em}
.grade.g-A{background:#e8f7f1;color:#087443}.grade.g-B{background:#eef6ff;color:#175cd3}.grade.g-C{background:#fff6e5;color:#b54708}.grade.g-D,.grade.g-F{background:#fef0ef;color:#b42318}
.badge{display:inline-block;padding:3px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;border:1px solid transparent;white-space:nowrap}
.badge.critical,.badge.high{background:#fef0ef;color:#b42318;border-color:#fecdca}
.badge.medium{background:#fff6e5;color:#b54708;border-color:#fedf89}
.badge.low{background:#eef6ff;color:#175cd3;border-color:#c7d7fe}
.badge.info{background:#f2f4f7;color:#475467;border-color:#e4e7ec}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:8px 0 0}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);background:#fafbfc}
td.num,th.num{text-align:right}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:#f2f4f7;padding:1px 5px;border-radius:4px;word-break:break-word}
.finding{border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 12px;background:#fff}
.finding.sev-critical,.finding.sev-high{border-left-color:#d92d20}
.finding.sev-medium{border-left-color:#f79009}
.finding.sev-low{border-left-color:#2e90fa}
.finding.sev-info{border-left-color:#98a2b3}
.finding-head{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-start;margin-bottom:8px}
.finding h3{margin:0;font-size:15.5px}
.finding-meta{font-size:12px;color:var(--muted);margin:0 0 10px;display:flex;gap:14px;flex-wrap:wrap}
.finding dl{display:grid;grid-template-columns:130px minmax(0,1fr);gap:6px 14px;margin:10px 0 0;font-size:13.5px}
.finding dt{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;padding-top:2px}
.finding dd{margin:0;word-break:break-word}
ul.clean{margin:6px 0 0;padding-left:20px}
ul.clean li{margin:0 0 5px}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.kv{display:grid;grid-template-columns:130px minmax(0,1fr);gap:6px 12px;font-size:13.5px;margin:0}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
.note{font-size:12.5px;color:var(--muted);border-top:1px solid var(--line);margin-top:16px;padding-top:12px}
.quick td:first-child{font-weight:600;white-space:nowrap}
footer{color:var(--muted);font-size:12px;padding:0 0 36px}
@media (max-width:760px){.hero{grid-template-columns:1fr}.grade{width:96px;height:96px;font-size:40px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.two-col{grid-template-columns:1fr}.finding dl{grid-template-columns:1fr}.top-meta{text-align:left}}
@media print{body{background:#fff;font-size:11px}header.top{background:#11151c!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}section{break-inside:avoid;border-color:#ccc}.finding{break-inside:avoid}}
</style>
</head>
<body>
<header class="top">
  <div class="wrap">
    <div class="top-row">
      <div>
        <p class="brand">{{.Brand}} · Security Posture</p>
        <h1>Security posture report</h1>
      </div>
      <div class="top-meta">
        Scan {{.Report.Meta.ScanID}}<br>
        {{.GeneratedAt.Format "2 January 2006, 15:04 UTC"}}<br>
        {{if .Report.Meta.Offline}}Offline mode{{else}}Online mode{{end}}
      </div>
    </div>
  </div>
</header>

<main class="wrap">
  <section>
    <div class="hero">
      <div class="grade g-{{.Report.Summary.Grade}}">{{.Report.Summary.Grade}}</div>
      <div>
        <h2>Executive summary</h2>
        <p>{{.GradeDescription}}</p>
        <p class="muted">{{if .Report.Meta.Organisation}}{{.Report.Meta.Organisation}} · {{end}}Scope: {{.Report.Meta.ScopeDescription}}</p>
        <div class="grid">
          <div class="stat"><span>Critical</span><strong>{{.Report.Summary.Critical}}</strong></div>
          <div class="stat"><span>High</span><strong>{{.Report.Summary.High}}</strong></div>
          <div class="stat"><span>Medium</span><strong>{{.Report.Summary.Medium}}</strong></div>
          <div class="stat"><span>Low</span><strong>{{.Report.Summary.Low}}</strong></div>
          <div class="stat"><span>Total</span><strong>{{.Report.Summary.Total}}</strong></div>
        </div>
      </div>
    </div>
    {{if .Top}}
    <h3>Top findings</h3>
    <ul class="clean">
      {{range .Top}}<li><span class="badge {{.Severity}}">{{.Severity.Label}}</span> <strong>{{.Title}}</strong> <span class="muted">({{.Category}})</span> — {{.Remediation}}</li>{{end}}
    </ul>
    {{end}}
    <h3>What to fix this week</h3>
    <ul class="clean">
      {{$any := false}}{{range .Report.Findings}}{{if ge .Severity.Rank 4}}{{$any = true}}<li><strong>{{.Title}}</strong> on <code>{{.Asset}}</code>: {{.Remediation}}</li>{{end}}{{end}}
      {{if not $any}}<li>No critical or high findings were identified in this scan.</li>{{end}}
    </ul>
  </section>

  <section>
    <h2>Scope and method</h2>
    <div class="two-col">
      <dl class="kv">
        <dt>Organisation</dt><dd>{{.Report.Meta.Organisation}}</dd>
        <dt>Targets</dt><dd>{{.Report.Meta.ScopeDescription}}</dd>
        <dt>Scan type</dt><dd>Passive, read-only checks</dd>
        <dt>Authorised by</dt><dd>{{if .Report.Meta.AuthorisedBy}}{{.Report.Meta.AuthorisedBy}}{{else}}Not recorded{{end}}</dd>
        <dt>Reference</dt><dd>{{if .Report.Meta.AuthorisationRef}}{{.Report.Meta.AuthorisationRef}}{{else}}Not recorded{{end}}</dd>
        <dt>Tool</dt><dd>{{.Report.Meta.Tool}} {{.Report.Meta.Version}} · rules {{.Report.Meta.RulesetVersion}}</dd>
        <dt>Started / finished</dt><dd>{{.Report.Meta.StartedAt.Format "2006-01-02 15:04:05 UTC"}} / {{.Report.Meta.FinishedAt.Format "15:04:05 UTC"}}</dd>
      </dl>
      <div>
        <h3>Limitations</h3>
        {{if .Report.Meta.Limitations}}
        <ul class="clean">{{range .Report.Meta.Limitations}}<li>{{.}}</li>{{end}}</ul>
        {{else}}<p class="muted">No scan limitations recorded.</p>{{end}}
        {{if .Report.Meta.ToolVersions}}
        <h3>External tools detected</h3>
        <ul class="clean">{{range $k, $v := .Report.Meta.ToolVersions}}<li><code>{{$k}}</code> {{$v}}</li>{{end}}</ul>
        {{end}}
      </div>
    </div>
    {{if .Categories}}
    <h3>Findings by category</h3>
    <table><thead><tr><th>Category</th><th class="num">Findings</th></tr></thead><tbody>
      {{range .Categories}}<tr><td>{{.Category}}</td><td class="num">{{.Count}}</td></tr>{{end}}
    </tbody></table>
    {{end}}
  </section>

  <section>
    <h2>Findings</h2>
    {{if not .Report.Findings}}<p class="muted">No findings were recorded for the checks in this scan.</p>{{end}}
    {{range .Report.Findings}}
    <article class="finding sev-{{.Severity}}">
      <div class="finding-head">
        <h3>{{.Title}}</h3>
        <span class="badge {{.Severity}}">{{.Severity.Label}}</span>
      </div>
      <p class="finding-meta"><span><code>{{.ID}}</code></span><span>{{.Category}}</span><span>Confidence: {{.Confidence}}</span><span>Asset: <code>{{.Asset}}</code></span></p>
      <dl>
        <dt>Evidence</dt><dd><code>{{.Evidence}}</code></dd>
        {{if .WhyItMatters}}<dt>Why it matters</dt><dd>{{.WhyItMatters}}</dd>{{end}}
        <dt>Remediation</dt><dd>{{.Remediation}}</dd>
        <dt>Owner / effort</dt><dd>{{.Owner}} · {{.Effort}}</dd>
        {{if .References}}<dt>References</dt><dd>{{range $i, $r := .References}}{{if $i}}; {{end}}{{$r}}{{end}}</dd>{{end}}
        {{if .ControlMappings}}<dt>Controls</dt><dd><ul class="clean">{{range .ControlMappings}}<li>{{.}}</li>{{end}}</ul></dd>{{end}}
      </dl>
    </article>
    {{end}}
  </section>

  <section>
    <h2>Remediation plan</h2>
    <h3>Now: critical and high</h3>
    <ul class="clean">
      {{range .Report.Findings}}{{if ge .Severity.Rank 4}}<li><strong>{{.Title}}</strong> ({{.Asset}}): {{.Remediation}}</li>{{end}}{{end}}
    </ul>
    <h3>Next 30 days: medium</h3>
    <ul class="clean">
      {{range .Report.Findings}}{{if eq .Severity.Rank 3}}<li><strong>{{.Title}}</strong> ({{.Asset}}): {{.Remediation}}</li>{{end}}{{end}}
    </ul>
    <h3>Next 90 days: low and hygiene</h3>
    <ul class="clean">
      {{range .Report.Findings}}{{if eq .Severity.Rank 2}}<li><strong>{{.Title}}</strong> ({{.Asset}}): {{.Remediation}}</li>{{end}}{{end}}
    </ul>
  </section>

  <section>
    <h2>Compliance mapping</h2>
    {{if .Controls}}
    <table><thead><tr><th>Control</th><th class="num">Findings mapped</th></tr></thead><tbody>
      {{range .Controls}}<tr><td>{{.Control}}</td><td class="num">{{.Count}}</td></tr>{{end}}
    </tbody></table>
    {{else}}<p class="muted">No controls were mapped.</p>{{end}}
    <p class="note">This is a mapping to recognised control language, not an audit, certification or legal opinion.</p>
  </section>

  <section>
    <h2>Incident reporting quick reference</h2>
    <table class="quick"><thead><tr><th>Authority</th><th>Window</th><th>Note</th></tr></thead><tbody>
      {{range .QuickReference}}<tr><td>{{.Authority}}</td><td>{{.Window}}</td><td>{{.Note}}</td></tr>{{end}}
    </tbody></table>
  </section>

  {{if .Report.Dependencies}}
  <section>
    <h2>Dependencies</h2>
    <table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>File</th></tr></thead><tbody>
      {{range .Report.Dependencies}}<tr><td>{{.Ecosystem}}</td><td>{{.Name}}</td><td>{{.Version}}</td><td><code>{{.File}}</code></td></tr>{{end}}
    </tbody></table>
  </section>
  {{end}}

  <section>
    <h2>Evidence appendix</h2>
    <dl class="kv">
      <dt>Scan ID</dt><dd>{{.Report.Meta.ScanID}}</dd>
      <dt>Tool</dt><dd>{{.Report.Meta.Tool}} {{.Report.Meta.Version}}</dd>
      <dt>Ruleset</dt><dd>{{.Report.Meta.RulesetVersion}}</dd>
      <dt>Started</dt><dd>{{.Report.Meta.StartedAt.Format "2006-01-02T15:04:05Z07:00"}}</dd>
      <dt>Finished</dt><dd>{{.Report.Meta.FinishedAt.Format "2006-01-02T15:04:05Z07:00"}}</dd>
      <dt>Passive scan</dt><dd>{{.Report.Meta.Passive}}</dd>
      {{if .Report.Meta.Exclusions}}<dt>Exclusions</dt><dd>{{range $i, $e := .Report.Meta.Exclusions}}{{if $i}}, {{end}}{{$e}}{{end}}</dd>{{end}}
    </dl>
    <p class="note">This report is an automated, read-only posture assessment. It is not a penetration test, audit or certification. Only scan systems you own or have written permission to assess.</p>
  </section>
</main>
<footer class="wrap">{{.Brand}} · Souq Posture · Generated {{.GeneratedAt.Format "2 January 2006 15:04 UTC"}}</footer>
</body>
</html>
`))

func RenderHTML(v View) ([]byte, error) {
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
