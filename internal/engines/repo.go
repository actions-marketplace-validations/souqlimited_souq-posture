package engines

import (
	"context"
	"fmt"
	"strings"

	"github.com/souqlimited/souq-posture/internal/collectors"
	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/redact"
)

func (s *Scanner) scanRepo(ctx context.Context, repoPath string, rep *model.Report) error {
	files, limitations, err := collectors.WalkRepo(repoPath, s.Opts.Exclusions, 5000, 1<<20)
	rep.Meta.Limitations = append(rep.Meta.Limitations, limitations...)
	if err != nil {
		return err
	}
	for _, f := range files {
		s.scanTextForRules(rep, f.RelPath, f.Content)
		s.scanIaC(rep, f.RelPath, f.Content)
	}

	deps := collectors.CollectDependencies(repoPath)
	rep.Dependencies = dedupeDeps(append(rep.Dependencies, deps...))
	if len(deps) > 0 {
		if s.Opts.Offline {
			rep.Meta.Limitations = append(rep.Meta.Limitations, "Dependency vulnerability lookup (OSV) skipped in offline mode.")
		} else {
			vulns, err := collectors.QueryOSV(ctx, s.HTTP, deps)
			if err != nil {
				rep.Meta.Limitations = append(rep.Meta.Limitations, "OSV dependency lookup failed: "+err.Error())
			} else {
				if len(vulns) > 100 {
					vulns = vulns[:100]
					rep.Meta.Limitations = append(rep.Meta.Limitations, "Dependency vulnerability findings capped at 100.")
				}
				for _, dv := range vulns {
					sev := model.ParseSeverity(dv.Vuln.Severity)
					evidence := fmt.Sprintf("%s %s (%s, %s)", dv.Dependency.Name, dv.Dependency.Version, dv.Dependency.Ecosystem, dv.Dependency.File)
					if dv.Vuln.Summary != "" {
						evidence += ": " + dv.Vuln.Summary
					}
					if len(dv.Vuln.Aliases) > 0 {
						evidence += " [aliases: " + strings.Join(dv.Vuln.Aliases, ", ") + "]"
					}
					evidence = redact.String(evidence)
					f := s.add(rep, "DEP-VULN", dv.Dependency.File, evidence)
					if f != nil {
						f.Title = fmt.Sprintf("Known vulnerability in %s %s", dv.Dependency.Name, dv.Dependency.Version)
						f.Severity = sev
						f.References = append(f.References, "https://osv.dev/vulnerability/"+dv.Vuln.ID)
					}
				}
			}
		}
	}
	return nil
}

func dedupeDeps(deps []model.Dependency) []model.Dependency {
	seen := map[string]bool{}
	out := make([]model.Dependency, 0, len(deps))
	for _, d := range deps {
		key := d.Ecosystem + "|" + strings.ToLower(d.Name) + "|" + d.Version + "|" + d.File
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}
