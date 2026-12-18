package engines_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-posture/internal/engines"
	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/report"
)

func TestScanRepoOffline(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"app.js": "const cfg = {\n  bvn: \"12345678901\",\n  api_key: \"sk_live_demo_1234567890abcdef\",\n};\n",
		".env":   "DATABASE_URL=postgres://demo_user:supersecret@db.example.test/app\n",
		"main.tf": `resource "aws_s3_bucket" "demo" {
  acl = "public-read"
}
`,
		"docker-compose.yml": `services:
  api:
    image: demo/api:latest
    privileged: true
`,
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scanner, err := engines.New(engines.Options{
		Repos:            []string{dir},
		Offline:          true,
		AuthorisedBy:     "Test Security",
		AuthorisationRef: "TEST-001",
		Organisation:     "Test Org",
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scanner.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if rep.Summary.Total == 0 {
		t.Fatal("expected findings")
	}
	ids := map[string]bool{}
	raw, _ := json.Marshal(rep)
	for _, leak := range []string{"12345678901", "sk_live_demo_1234567890abcdef", "supersecret"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("report leaks raw value %q", leak)
		}
	}
	for _, f := range rep.Findings {
		ids[f.ID] = true
		if len(f.ControlMappings) == 0 {
			t.Errorf("finding %s has no control mappings", f.ID)
		}
	}
	for _, want := range []string{"NG-PII-BVN", "SEC-GENERIC-API-KEY", "SEC-DB-URL", "IAC-TF-PUBLIC-STORAGE", "IAC-COMPOSE-PRIVILEGED"} {
		if !ids[want] {
			t.Errorf("expected finding %s; got %v", want, ids)
		}
	}
	out := t.TempDir()
	paths, err := report.WriteAll(out, rep, []string{"html", "pdf", "md", "json", "sarif"}, "Test Brand")
	if err != nil {
		t.Fatalf("write reports: %v", err)
	}
	for _, key := range []string{"html", "pdf", "md", "json", "sarif"} {
		if _, ok := paths[key]; !ok {
			t.Errorf("missing output %s", key)
		}
	}
	pdf, err := os.ReadFile(filepath.Join(out, "report.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) {
		t.Error("PDF does not start with PDF header")
	}
	html, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "Security posture report") {
		t.Error("HTML report missing title")
	}
	var parsed model.Report
	jsonBytes, err := os.ReadFile(filepath.Join(out, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Errorf("invalid JSON report: %v", err)
	}
	sarifBytes, err := os.ReadFile(filepath.Join(out, "report.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Errorf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("unexpected SARIF version: %v", sarif["version"])
	}
}
