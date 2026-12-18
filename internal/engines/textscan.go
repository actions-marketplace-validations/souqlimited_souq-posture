package engines

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/redact"
	"github.com/souqlimited/souq-posture/internal/rules"
)

type textMatch struct {
	ruleID   string
	asset    string
	lines    []string
	count    int
	firstPos int
}

func (s *Scanner) scanTextForRules(rep *model.Report, asset, content string) {
	if content == "" {
		return
	}
	groups := map[string]*textMatch{}
	order := []string{}
	for _, id := range s.Rules.Order {
		r := s.Rules.Rules[id]
		if r.Detection.Type != "regex" && r.Detection.Type != "labeled_regex" {
			continue
		}
		re := s.Rules.Regex(r.ID)
		if re == nil {
			continue
		}
		limit := 0
		for _, loc := range re.FindAllStringIndex(content, 400) {
			if !s.matchAllowed(r, content, loc[0], loc[1]) {
				continue
			}
			// Skip very common placeholder values.
			matched := content[loc[0]:loc[1]]
			if isPlaceholder(matched) {
				continue
			}
			key := r.ID + "|" + asset
			g, ok := groups[key]
			if !ok {
				g = &textMatch{ruleID: r.ID, asset: asset, firstPos: loc[0]}
				groups[key] = g
				order = append(order, key)
			}
			g.count++
			if len(g.lines) < 3 {
				line, lineNo := surroundingLine(content, loc[0], loc[1])
				red := redact.Snippet(line)
				if red != "" {
					entry := fmt.Sprintf("line %d: %s", lineNo, red)
					if !containsString(g.lines, entry) {
						g.lines = append(g.lines, entry)
					}
				}
			}
			limit++
			if limit >= 100 {
				break
			}
		}
	}
	for _, key := range order {
		g := groups[key]
		evidence := strings.Join(g.lines, " | ")
		if g.count > len(g.lines) && len(g.lines) > 0 {
			evidence += fmt.Sprintf(" (+%d more matches)", g.count-len(g.lines))
		}
		if evidence == "" {
			evidence = fmt.Sprintf("%d match(es) found; value redacted", g.count)
		}
		s.add(rep, g.ruleID, g.asset, evidence)
	}
}

func (s *Scanner) matchAllowed(r rules.Rule, content string, start, end int) bool {
	if r.Detection.Type != "labeled_regex" {
		return true
	}
	if len(r.Detection.Keywords) == 0 {
		return true
	}
	// Look for a label on the same line first. This avoids matching an
	// adjacent field's value in a configuration file.
	lineStart := strings.LastIndex(content[:start], "\n")
	lineStart++
	lineEnd := len(content)
	if idx := strings.Index(content[end:], "\n"); idx >= 0 {
		lineEnd = end + idx
	}
	line := strings.ToLower(content[lineStart:lineEnd])
	for _, kw := range r.Detection.Keywords {
		if kw != "" && strings.Contains(line, strings.ToLower(kw)) {
			return true
		}
	}
	if !r.Detection.RequireKeyword {
		return true
	}
	return false
}

var placeholderRe = regexp.MustCompile(`(?i)^(?:x+|y+|z+|0+|1+|changeme|placeholder|dummy|example|test|sample|fake|redacted|your[_-]?(?:key|secret|token|password))$`)

func isPlaceholder(v string) bool {
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if len(v) < 6 {
		return false
	}
	if placeholderRe.MatchString(v) {
		return true
	}
	// Common documentation placeholders.
	low := strings.ToLower(v)
	return strings.Contains(low, "your_") || strings.Contains(low, "your-") || strings.Contains(low, "<") || strings.Contains(low, "xxxx")
}

func surroundingLine(content string, start, end int) (string, int) {
	lineStart := strings.LastIndex(content[:start], "\n")
	lineStart++
	lineEndRel := strings.Index(content[end:], "\n")
	lineEnd := len(content)
	if lineEndRel >= 0 {
		lineEnd = end + lineEndRel
	}
	line := content[lineStart:lineEnd]
	lineNo := strings.Count(content[:lineStart], "\n") + 1
	return line, lineNo
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
