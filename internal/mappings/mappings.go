package mappings

import (
	"fmt"
	"sort"
	"strings"

	rulepacks "github.com/souqlimited/souq-posture/rules"
	"gopkg.in/yaml.v3"

	"github.com/souqlimited/souq-posture/internal/model"
)

type Control struct {
	ID         string   `yaml:"id"`
	Title      string   `yaml:"title"`
	Categories []string `yaml:"categories"`
}

type Framework struct {
	Name     string    `yaml:"name"`
	FullName string    `yaml:"full_name"`
	Controls []Control `yaml:"controls"`
}

type File struct {
	Version    string      `yaml:"version"`
	Name       string      `yaml:"name"`
	Frameworks []Framework `yaml:"frameworks"`
}

type Mapper struct {
	Version    string
	Frameworks []Framework
	byCategory map[string][]string
}

func Load() (*Mapper, error) {
	data, err := rulepacks.FS.ReadFile("cbn-csf-map.yaml")
	if err != nil {
		return nil, fmt.Errorf("read mappings: %w", err)
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse mappings: %w", err)
	}
	m := &Mapper{Version: f.Version, Frameworks: f.Frameworks, byCategory: map[string][]string{}}
	for _, fw := range f.Frameworks {
		for _, c := range fw.Controls {
			label := fmt.Sprintf("%s - %s: %s", fw.Name, c.ID, c.Title)
			for _, cat := range c.Categories {
				key := strings.ToLower(cat)
				if !contains(m.byCategory[key], label) {
					m.byCategory[key] = append(m.byCategory[key], label)
				}
			}
		}
	}
	for k := range m.byCategory {
		sort.Strings(m.byCategory[k])
	}
	return m, nil
}

func (m *Mapper) Apply(f *model.Finding) {
	if m == nil {
		return
	}
	existing := map[string]bool{}
	for _, c := range f.ControlMappings {
		existing[c] = true
	}
	for _, c := range m.byCategory[strings.ToLower(f.Category)] {
		if !existing[c] {
			f.ControlMappings = append(f.ControlMappings, c)
			existing[c] = true
		}
	}
	// Rule-specific mappings from the rule packs are folded in by the engine.
	sort.Strings(f.ControlMappings)
}

// FrameworkCounts returns how many findings map to each framework prefix.
func (m *Mapper) FrameworkCounts(findings []model.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		seen := map[string]bool{}
		for _, c := range f.ControlMappings {
			parts := strings.SplitN(c, " - ", 2)
			if len(parts) == 0 || seen[parts[0]] {
				continue
			}
			seen[parts[0]] = true
			out[parts[0]]++
		}
	}
	return out
}

func (m *Mapper) FrameworkNames() []string {
	names := make([]string, 0, len(m.Frameworks))
	for _, fw := range m.Frameworks {
		names = append(names, fw.Name)
	}
	return names
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
