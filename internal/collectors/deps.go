package collectors

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/souqlimited/souq-posture/internal/model"
)

func CollectDependencies(root string) []model.Dependency {
	found := map[string]model.Dependency{}
	add := func(d model.Dependency) {
		if d.Name == "" || d.Version == "" {
			return
		}
		key := d.Ecosystem + "|" + strings.ToLower(d.Name) + "|" + d.Version
		if _, ok := found[key]; !ok {
			found[key] = d
		}
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		parseDependencyFile(root, filepath.Base(root), add)
	} else {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			parseDependencyFile(path, filepath.ToSlash(rel), add)
			return nil
		})
	}
	out := make([]model.Dependency, 0, len(found))
	for _, d := range found {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func parseDependencyFile(path, rel string, add func(model.Dependency)) {
	base := filepath.Base(path)
	switch base {
	case "package-lock.json":
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var lock struct {
			Packages map[string]struct {
				Version string `json:"version"`
			} `json:"packages"`
			Dependencies map[string]struct {
				Version string `json:"version"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(data, &lock) == nil {
			for k, v := range lock.Packages {
				name := strings.TrimPrefix(k, "node_modules/")
				if name == "" || v.Version == "" || strings.Contains(name, "node_modules/") {
					continue
				}
				add(model.Dependency{Ecosystem: "npm", Name: name, Version: v.Version, File: rel})
			}
			for name, v := range lock.Dependencies {
				if v.Version != "" {
					add(model.Dependency{Ecosystem: "npm", Name: name, Version: v.Version, File: rel})
				}
			}
		}
	case "go.sum":
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			if strings.HasSuffix(fields[1], "/go.mod") {
				continue
			}
			add(model.Dependency{Ecosystem: "Go", Name: fields[0], Version: fields[1], File: rel})
		}
	case "requirements.txt":
		re := regexp.MustCompile(`^([A-Za-z0-9_.\-]+)==([^\s;#]+)`)
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
				continue
			}
			if m := re.FindStringSubmatch(line); len(m) == 3 {
				add(model.Dependency{Ecosystem: "PyPI", Name: m[1], Version: m[2], File: rel})
			}
		}
	case "Gemfile.lock":
		re := regexp.MustCompile(`^\s{4}([A-Za-z0-9_\-]+) \(([0-9][^)]+)\)$`)
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); len(m) == 3 {
				add(model.Dependency{Ecosystem: "RubyGems", Name: m[1], Version: m[2], File: rel})
			}
		}
	}
}

type OSVVuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Severity string   `json:"-"`
}

type DependencyVuln struct {
	Dependency model.Dependency
	Vuln       OSVVuln
}

func QueryOSV(ctx context.Context, hc *HTTPClient, deps []model.Dependency) ([]DependencyVuln, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	type pkg struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	type query struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
	}
	type queryReq struct {
		Queries []query `json:"queries"`
	}
	type batchResp struct {
		Results []struct {
			Vulns []struct {
				ID      string   `json:"id"`
				Summary string   `json:"summary"`
				Aliases []string `json:"aliases"`
			} `json:"vulns"`
		} `json:"results"`
	}
	qs := make([]query, 0, len(deps))
	for _, d := range deps {
		qs = append(qs, query{Package: pkg{Ecosystem: d.Ecosystem, Name: d.Name}, Version: d.Version})
	}
	body, _ := json.Marshal(queryReq{Queries: qs})
	req, err := newJSONPost("https://api.osv.dev/v1/querybatch", body)
	if err != nil {
		return nil, err
	}
	res, err := hc.doRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("osv querybatch status %d", res.StatusCode)
	}
	var br batchResp
	if err := json.Unmarshal(res.Body, &br); err != nil {
		return nil, err
	}
	out := []DependencyVuln{}
	seenDetail := map[string]OSVVuln{}
	detailFetches := 0
	for i, r := range br.Results {
		if i >= len(deps) {
			break
		}
		for _, v := range r.Vulns {
			detail, ok := seenDetail[v.ID]
			if !ok && detailFetches < 25 {
				detailFetches++
				detail = fetchOSVDetail(ctx, hc, v.ID)
				if detail.ID == "" {
					detail.ID = v.ID
					detail.Summary = v.Summary
					detail.Aliases = v.Aliases
					detail.Severity = "high"
				}
				seenDetail[v.ID] = detail
				ok = true
			}
			if !ok {
				detail = OSVVuln{ID: v.ID, Summary: v.Summary, Aliases: v.Aliases, Severity: "high"}
			}
			out = append(out, DependencyVuln{Dependency: deps[i], Vuln: detail})
		}
	}
	return out, nil
}

func fetchOSVDetail(ctx context.Context, hc *HTTPClient, id string) OSVVuln {
	res, err := hc.Get(ctx, "https://api.osv.dev/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil || res.StatusCode != 200 {
		return OSVVuln{}
	}
	var raw struct {
		ID       string   `json:"id"`
		Summary  string   `json:"summary"`
		Aliases  []string `json:"aliases"`
		Database struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	if json.Unmarshal(res.Body, &raw) != nil {
		return OSVVuln{}
	}
	sev := strings.ToLower(raw.Database.Severity)
	switch sev {
	case "critical", "high", "medium", "moderate", "low":
		if sev == "moderate" {
			sev = "medium"
		}
	default:
		sev = "high"
	}
	return OSVVuln{ID: raw.ID, Summary: raw.Summary, Aliases: raw.Aliases, Severity: sev}
}
