package engines

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/redact"
)

type iacCheck struct {
	ruleID string
	exts   []string
	re     *regexp.Regexp
	guard  func(name, content string) bool
}

var iacChecks = []iacCheck{
	{
		ruleID: "IAC-TF-PUBLIC-STORAGE",
		exts:   []string{".tf"},
		re:     regexp.MustCompile(`(?i)\bacl\s*=\s*"public-read(?:-write)?"`),
	},
	{
		ruleID: "IAC-TF-PUBLIC-DB",
		exts:   []string{".tf"},
		re:     regexp.MustCompile(`(?i)\bpublicly_accessible\s*=\s*true`),
	},
	{
		ruleID: "IAC-TF-ENCRYPTION-OFF",
		exts:   []string{".tf"},
		re:     regexp.MustCompile(`(?i)\b(?:storage_)?encrypted\s*=\s*false`),
	},
	{
		ruleID: "IAC-OPEN-INGRESS",
		exts:   []string{".tf"},
		re:     regexp.MustCompile(`(?is)cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"`),
	},
	{
		ruleID: "IAC-K8S-PRIVILEGED",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)\bprivileged\s*:\s*true`),
		guard:  isKubernetes,
	},
	{
		ruleID: "IAC-K8S-HOST-NAMESPACE",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)\bhost(?:Network|PID|IPC)\s*:\s*true`),
		guard:  isKubernetes,
	},
	{
		ruleID: "IAC-K8S-LATEST-TAG",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?mi)^\s*image\s*:\s*[^\s:]+:latest\s*$`),
		guard:  isKubernetes,
	},
	{
		ruleID: "IAC-COMPOSE-PRIVILEGED",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)\bprivileged\s*:\s*true`),
		guard:  isCompose,
	},
	{
		ruleID: "IAC-COMPOSE-HOST-NETWORK",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)\bnetwork_mode\s*:\s*["']?host["']?`),
		guard:  isCompose,
	},
	{
		ruleID: "IAC-COMPOSE-DOCKER-SOCKET",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)/var/run/docker\.sock`),
		guard:  isCompose,
	},
	{
		ruleID: "IAC-COMPOSE-CAP-SYS-ADMIN",
		exts:   []string{".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)\bSYS_ADMIN\b`),
		guard:  isCompose,
	},
	{
		ruleID: "IAC-CFN-PUBLIC",
		exts:   []string{".json", ".template", ".yaml", ".yml"},
		re:     regexp.MustCompile(`(?i)(?:"?PubliclyAccessible"?\s*[:=]\s*true|"?AccessControl"?\s*[:=]\s*"?PublicRead|"PublicAccessBlockConfiguration"\s*:\s*false)`),
		guard:  isCloudFormation,
	},
}

func (s *Scanner) scanIaC(rep *model.Report, relPath, content string) {
	ext := strings.ToLower(filepath.Ext(relPath))
	name := strings.ToLower(filepath.Base(relPath))
	for _, chk := range iacChecks {
		if !containsString(chk.exts, ext) {
			continue
		}
		if chk.guard != nil && !chk.guard(name, content) {
			continue
		}
		locs := chk.re.FindAllStringIndex(content, 20)
		if len(locs) == 0 {
			continue
		}
		lines := []string{}
		for _, loc := range locs {
			line, lineNo := surroundingLine(content, loc[0], loc[1])
			entry := fmt.Sprintf("line %d: %s", lineNo, redact.Snippet(line))
			if !containsString(lines, entry) {
				lines = append(lines, entry)
			}
			if len(lines) >= 3 {
				break
			}
		}
		evidence := strings.Join(lines, " | ")
		if len(locs) > len(lines) {
			evidence += fmt.Sprintf(" (+%d more matches)", len(locs)-len(lines))
		}
		s.add(rep, chk.ruleID, relPath, evidence)
	}
}

func isKubernetes(_, content string) bool {
	low := strings.ToLower(content)
	return strings.Contains(low, "apiversion:") && strings.Contains(low, "kind:")
}

func isCompose(_, content string) bool {
	low := strings.ToLower(content)
	if !strings.Contains(low, "services:") {
		return false
	}
	return strings.Contains(low, "image:") || strings.Contains(low, "container_name:") || strings.Contains(low, "ports:")
}

func isCloudFormation(name, content string) bool {
	if strings.Contains(name, "cfn") || strings.Contains(name, "cloudformation") || strings.HasSuffix(name, ".template") {
		return true
	}
	return strings.Contains(content, "AWSTemplateFormatVersion")
}
