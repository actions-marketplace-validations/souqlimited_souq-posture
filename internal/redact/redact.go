package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	awsKeyRe     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	googleKeyRe  = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	slackTokenRe = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	bearerRe     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-_\.]{16,}`)
	dbURLRe      = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:'"<>]+:[^\s@'"<>]+@[^\s'"<>]+`)
	envSecretRe  = regexp.MustCompile(`(?i)(\b[A-Z0-9_\-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|APP[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_\-]*\s*[:=]\s*["']?)([^\s"',;]{6,})(["']?)`)
	assignRe     = regexp.MustCompile(`(?i)(\b(?:api[_-]?key|secret[_-]?key|app[_-]?secret|access[_-]?token|auth[_-]?token|jwt[_-]?secret|client[_-]?secret|password|passwd|secret)\s*[:=]\s*["']?)([^\s"',;]{6,})(["']?)`)
	emailRe      = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)
	tinRe        = regexp.MustCompile(`\b\d{8}-\d{4}\b`)
	longNumberRe = regexp.MustCompile(`\b\d{10,}\b`)
)

// String masks secrets, personal data and long identifiers in text intended
// for reports or logs. It is a safety net, not a substitute for careful
// evidence collection.
func String(s string) string {
	if s == "" {
		return s
	}
	s = privateKeyRe.ReplaceAllString(s, "[REDACTED:PRIVATE_KEY]")
	s = dbURLRe.ReplaceAllString(s, "[REDACTED:DB_URL]")
	s = awsKeyRe.ReplaceAllString(s, "[REDACTED:AWS_KEY]")
	s = googleKeyRe.ReplaceAllString(s, "[REDACTED:GOOGLE_KEY]")
	s = slackTokenRe.ReplaceAllString(s, "[REDACTED:SLACK_TOKEN]")
	s = bearerRe.ReplaceAllString(s, "Bearer [REDACTED:TOKEN]")
	s = envSecretRe.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = assignRe.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = emailRe.ReplaceAllString(s, "[REDACTED:EMAIL]")
	s = tinRe.ReplaceAllString(s, "[REDACTED:TIN]")
	s = longNumberRe.ReplaceAllString(s, "[REDACTED:NUMBER]")
	return s
}

// MaskNumber keeps a short hint so an investigator can correlate a finding
// without exposing the full identifier.
func MaskNumber(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return "[REDACTED]"
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// Hash returns a short stable fingerprint for evidence references.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}

// Snippet trims a long line around a match and masks it.
func Snippet(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 180 {
		line = line[:177] + "..."
	}
	return String(line)
}
