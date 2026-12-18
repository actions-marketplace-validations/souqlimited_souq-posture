package rules_test

import (
	"testing"

	"github.com/souqlimited/souq-posture/internal/mappings"
	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/rules"
)

func TestLoadCatalog(t *testing.T) {
	cat, err := rules.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	if cat.Version == "" {
		t.Fatal("catalog version is empty")
	}
	for _, id := range []string{"NG-PII-BVN", "SEC-AWS-ACCESS-KEY", "WEB-HDR-HSTS", "TLS-CERT-EXPIRED", "IAC-TF-PUBLIC-STORAGE", "EMAIL-SPF-MISSING", "CONT-VULN"} {
		if _, ok := cat.Lookup(id); !ok {
			t.Errorf("missing rule %s", id)
		}
	}
	if cat.Regex("NG-PII-BVN") == nil {
		t.Error("NG-PII-BVN regex was not compiled")
	}
	if cat.Regex("WEB-HDR-HSTS") != nil {
		t.Error("header rule should not have a regex")
	}
}

func TestMappingsLoad(t *testing.T) {
	m, err := mappings.Load()
	if err != nil {
		t.Fatalf("load mappings: %v", err)
	}
	if len(m.Frameworks) < 4 {
		t.Fatalf("expected multiple frameworks, got %d", len(m.Frameworks))
	}
	f := model.Finding{ID: "X", Category: "PII"}
	m.Apply(&f)
	if len(f.ControlMappings) == 0 {
		t.Fatal("expected mapped controls for PII")
	}
}
