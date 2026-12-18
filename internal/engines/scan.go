package engines

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/souqlimited/souq-posture/internal/collectors"
	"github.com/souqlimited/souq-posture/internal/mappings"
	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/redact"
	"github.com/souqlimited/souq-posture/internal/rules"
)

const (
	ToolName    = "souqposture"
	ToolVersion = "0.1.0"
)

type Options struct {
	Domains          []string
	Repos            []string
	Image            string
	Offline          bool
	AllowPrivate     bool
	AuthorisedBy     string
	AuthorisationRef string
	Organisation     string
	Brand            string
	Exclusions       []string
	ExternalTools    bool
}

type Scanner struct {
	Opts   Options
	Rules  *rules.Catalog
	Mapper *mappings.Mapper
	HTTP   *collectors.HTTPClient
	Now    func() time.Time
}

func New(opts Options) (*Scanner, error) {
	cat, err := rules.Load()
	if err != nil {
		return nil, err
	}
	mp, err := mappings.Load()
	if err != nil {
		return nil, err
	}
	timeout := 12 * time.Second
	if opts.Offline {
		timeout = 2 * time.Second
	}
	return &Scanner{
		Opts:   opts,
		Rules:  cat,
		Mapper: mp,
		HTTP:   collectors.NewHTTPClient(timeout),
		Now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *Scanner) Run(ctx context.Context) (*model.Report, error) {
	if len(s.Opts.Domains) == 0 && len(s.Opts.Repos) == 0 && s.Opts.Image == "" {
		return nil, errors.New("no scan target configured")
	}
	if s.Opts.Offline && len(s.Opts.Domains) > 0 {
		return nil, errors.New("domain scans require online mode; remove --offline or scan a repository instead")
	}
	started := s.Now()
	rep := &model.Report{
		Meta: model.ScanMeta{
			Tool:             ToolName,
			Version:          ToolVersion,
			RulesetVersion:   s.Rules.Version,
			ScanID:           newScanID(),
			StartedAt:        started,
			Organisation:     defaultString(s.Opts.Organisation, "Organisation not specified"),
			Brand:            defaultString(s.Opts.Brand, defaultString(s.Opts.Organisation, "Souq Posture")),
			AuthorisedBy:     s.Opts.AuthorisedBy,
			AuthorisationRef: s.Opts.AuthorisationRef,
			Exclusions:       s.Opts.Exclusions,
			Offline:          s.Opts.Offline,
			Passive:          true,
			ToolVersions:     DetectToolVersions(ctx),
		},
	}
	targets := []string{}
	if len(s.Opts.Domains) > 0 {
		for _, d := range s.Opts.Domains {
			if err := collectors.ValidatePublicHost(ctx, d, s.Opts.AllowPrivate); err != nil {
				return nil, fmt.Errorf("domain %s: %w", d, err)
			}
			targets = append(targets, "https://"+d)
			if err := s.scanDomain(ctx, d, rep); err != nil {
				rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("domain %s: %v", d, err))
			}
		}
	}
	for _, repo := range s.Opts.Repos {
		targets = append(targets, "repo:"+repo)
		if err := s.scanRepo(ctx, repo, rep); err != nil {
			rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("repo %s: %v", repo, err))
		}
	}
	if s.Opts.Image != "" {
		targets = append(targets, "image:"+s.Opts.Image)
		if err := s.scanImage(ctx, s.Opts.Image, rep); err != nil {
			rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("image %s: %v", s.Opts.Image, err))
		}
	}
	if s.Opts.Offline {
		rep.Meta.Limitations = append(rep.Meta.Limitations, "Offline mode: OSV dependency vulnerability lookup was skipped and no network checks were run.")
	}
	rep.Meta.Targets = targets
	rep.Meta.ScopeDescription = strings.Join(targets, ", ")
	rep.Meta.FinishedAt = s.Now()
	rep.Meta.Passive = true

	// Apply mappings, deduplicate controls and sort findings.
	for i := range rep.Findings {
		s.Mapper.Apply(&rep.Findings[i])
		rep.Findings[i].ControlMappings = uniqueSorted(rep.Findings[i].ControlMappings)
	}
	rep.Findings = dedupeFindings(rep.Findings)
	sortFindings(rep.Findings)
	rep.Summarize()
	return rep, nil
}

func (s *Scanner) makeFinding(id, asset, evidence string) (model.Finding, bool) {
	r, ok := s.Rules.Lookup(id)
	if !ok {
		return model.Finding{}, false
	}
	now := s.Now()
	f := model.Finding{
		ID:           r.ID,
		Title:        r.Title,
		Category:     r.Category,
		Severity:     model.ParseSeverity(r.Severity),
		Confidence:   defaultString(r.Confidence, "medium"),
		Asset:        asset,
		Evidence:     redact.String(strings.TrimSpace(evidence)),
		Description:  r.Description,
		WhyItMatters: r.WhyItMatters,
		Remediation:  r.Remediation,
		Effort:       defaultString(r.Effort, "low"),
		Owner:        defaultString(r.Owner, "Engineering"),
		References:   append([]string{}, r.References...),
		FirstSeen:    now,
		LastSeen:     now,
		Status:       "open",
	}
	for fw, vals := range r.Mappings {
		for _, v := range vals {
			f.ControlMappings = append(f.ControlMappings, fw+" - "+v)
		}
	}
	return f, true
}

func (s *Scanner) add(rep *model.Report, id, asset, evidence string) *model.Finding {
	f, ok := s.makeFinding(id, asset, evidence)
	if !ok {
		return nil
	}
	rep.Findings = append(rep.Findings, f)
	return &rep.Findings[len(rep.Findings)-1]
}

func (s *Scanner) addSeverity(rep *model.Report, id, asset, evidence string, sev model.Severity) {
	f := s.add(rep, id, asset, evidence)
	if f != nil && sev != "" {
		f.Severity = sev
	}
}

func sortFindings(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		return findings[i].Asset < findings[j].Asset
	})
}

func dedupeFindings(findings []model.Finding) []model.Finding {
	seen := map[string]bool{}
	out := findings[:0]
	for _, f := range findings {
		key := f.ID + "|" + f.Asset + "|" + f.Evidence
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	var last string
	for _, v := range in {
		if v == "" || v == last {
			continue
		}
		out = append(out, v)
		last = v
	}
	return out
}

func newScanID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("scan-%d", time.Now().Unix())
	}
	return "scan-" + hex.EncodeToString(b)
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
