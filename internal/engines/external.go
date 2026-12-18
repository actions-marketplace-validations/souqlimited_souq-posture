package engines

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

var externalToolArgs = map[string][]string{
	"trivy":      {"--version"},
	"semgrep":    {"--version"},
	"gitleaks":   {"version"},
	"testssl.sh": {"--version"},
	"nuclei":     {"-version"},
	"zap.sh":     {"-version"},
}

func DetectToolVersions(ctx context.Context) map[string]string {
	out := map[string]string{}
	for name, args := range externalToolArgs {
		bin, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		cmd := exec.CommandContext(cctx, bin, args...)
		data, err := cmd.CombinedOutput()
		cancel()
		if err != nil && len(data) == 0 {
			out[name] = "installed (version unavailable)"
			continue
		}
		line := strings.TrimSpace(strings.Split(string(data), "\n")[0])
		if len(line) > 120 {
			line = line[:120]
		}
		if line == "" {
			line = "installed"
		}
		out[name] = line
	}
	return out
}
