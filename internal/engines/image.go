package engines

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/redact"
)

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func (s *Scanner) scanImage(ctx context.Context, image string, rep *model.Report) error {
	bin, err := exec.LookPath("trivy")
	if err != nil {
		rep.Meta.Limitations = append(rep.Meta.Limitations, "Container image scan skipped: trivy is not installed on PATH.")
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "image", "--quiet", "--format", "json", "--scanners", "vuln", image)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("trivy failed: %w", err)
	}
	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil {
		return fmt.Errorf("parse trivy output: %w", err)
	}
	count := 0
	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			if count >= 150 {
				rep.Meta.Limitations = append(rep.Meta.Limitations, "Container image vulnerability findings capped at 150.")
				break
			}
			count++
			ev := fmt.Sprintf("%s %s in %s", v.PkgName, v.InstalledVersion, res.Target)
			if v.VulnerabilityID != "" {
				ev += " — " + v.VulnerabilityID
			}
			if v.Title != "" {
				ev += ": " + v.Title
			}
			if v.FixedVersion != "" {
				ev += " (fixed in " + v.FixedVersion + ")"
			}
			f := s.add(rep, "CONT-VULN", "image:"+image, redact.String(ev))
			if f != nil {
				f.Severity = model.ParseSeverity(strings.ToLower(v.Severity))
				f.Title = "Container package vulnerability: " + v.PkgName
				if v.VulnerabilityID != "" {
					f.References = append(f.References, "https://osv.dev/vulnerability/"+v.VulnerabilityID)
				}
			}
		}
	}
	return nil
}
