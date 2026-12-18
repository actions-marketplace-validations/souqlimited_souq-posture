package redact

import (
	"strings"
	"testing"
)

func TestStringMasksSecretsAndPII(t *testing.T) {
	input := `bvn: "12345678901"
aws_key = AKIAIOSFODNN7EXAMPLE
api_key: "sk_live_demo_1234567890abcdef"
DATABASE_URL=postgres://demo_user:supersecret@db.example.test/app
email: customer@example.com
tin: "12345678-0001"
-----BEGIN PRIVATE KEY-----
ZGVtb2tleWRlbW9rZXk=
-----END PRIVATE KEY-----`
	out := String(input)
	for _, leak := range []string{
		"12345678901", "AKIAIOSFODNN7EXAMPLE", "sk_live_demo_1234567890abcdef",
		"supersecret", "customer@example.com", "12345678-0001", "ZGVtb2tleWRlbW9rZXk=",
	} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted output still contains %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "[REDACTED") {
		t.Errorf("expected redaction markers, got:\n%s", out)
	}
}

func TestHashStable(t *testing.T) {
	if Hash("same") != Hash("same") {
		t.Fatal("hash should be stable")
	}
	if Hash("same") == Hash("different") {
		t.Fatal("different inputs should hash differently")
	}
}

func TestMaskNumber(t *testing.T) {
	got := MaskNumber("12345678901")
	if got != "12*******01" {
		t.Fatalf("unexpected mask: %q", got)
	}
}
