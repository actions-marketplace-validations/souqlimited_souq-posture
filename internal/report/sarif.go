package report

import (
	"encoding/json"
	"strings"

	"github.com/souqlimited/souq-posture/internal/model"
)

func RenderSARIF(r *model.Report) ([]byte, error) {
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name,omitempty"`
		ShortDescription map[string]any `json:"shortDescription,omitempty"`
		Help             map[string]any `json:"help,omitempty"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type location struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID     string         `json:"ruleId"`
		Level      string         `json:"level"`
		Message    map[string]any `json:"message"`
		Locations  []location     `json:"locations"`
		Properties map[string]any `json:"properties,omitempty"`
	}
	rules := map[string]rule{}
	order := []string{}
	results := []result{}
	for _, f := range r.Findings {
		if _, ok := rules[f.ID]; !ok {
			rules[f.ID] = rule{
				ID:               f.ID,
				Name:             f.Title,
				ShortDescription: map[string]any{"text": f.Title},
				Help:             map[string]any{"text": f.Remediation, "markdown": f.Remediation},
				Properties: map[string]any{
					"category":   f.Category,
					"severity":   string(f.Severity),
					"confidence": f.Confidence,
					"mappings":   f.ControlMappings,
				},
			}
			order = append(order, f.ID)
		}
		level := "note"
		switch f.Severity {
		case model.SeverityCritical, model.SeverityHigh:
			level = "error"
		case model.SeverityMedium:
			level = "warning"
		}
		loc := location{}
		loc.PhysicalLocation.ArtifactLocation.URI = f.Asset
		msg := strings.TrimSpace(f.Title + ". " + f.Evidence)
		results = append(results, result{
			RuleID:    f.ID,
			Level:     level,
			Message:   map[string]any{"text": msg},
			Locations: []location{loc},
			Properties: map[string]any{
				"severity":    string(f.Severity),
				"confidence":  f.Confidence,
				"remediation": f.Remediation,
			},
		})
	}
	ruleList := make([]rule, 0, len(order))
	for _, id := range order {
		ruleList = append(ruleList, rules[id])
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           r.Meta.Tool,
						"version":        r.Meta.Version,
						"informationUri": "https://souqlimited.org",
						"rules":          ruleList,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
