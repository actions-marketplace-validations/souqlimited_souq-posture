package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/souqlimited/souq-posture/internal/engines"
	"github.com/souqlimited/souq-posture/internal/model"
	"github.com/souqlimited/souq-posture/internal/report"
)

const scopeTemplate = `# Souq Posture scope file
# Only scan systems you own or have written permission to test.
organisation: "Your Organisation"
brand: "Souq Posture"
authorised_by: ""
authorisation_ref: ""

# Add one or more domains or repositories.
domains: []
repos: []
# Exclusions apply to repository paths and file names.
exclude: []
# image: "your-registry/your-image:tag"

offline: false
allow_private: false
formats: ["html", "pdf", "md", "json"]
output: "souqposture-report"
# fail_on: "high"   # exit 1 if a finding at or above this severity is found
`

type config struct {
	Organisation     string   `yaml:"organisation"`
	Brand            string   `yaml:"brand"`
	Domains          []string `yaml:"domains"`
	Repos            []string `yaml:"repos"`
	Image            string   `yaml:"image"`
	Exclude          []string `yaml:"exclude"`
	AuthorisedBy     string   `yaml:"authorised_by"`
	AuthorisationRef string   `yaml:"authorisation_ref"`
	Offline          bool     `yaml:"offline"`
	AllowPrivate     bool     `yaml:"allow_private"`
	Formats          []string `yaml:"formats"`
	Output           string   `yaml:"output"`
	FailOn           string   `yaml:"fail_on"`
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*m = append(*m, part)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:])
	case "report":
		return cmdReport(args[1:])
	case "init":
		return cmdInit(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("souqposture %s\n", engines.ToolVersion)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `Souq Posture - read-only security posture scanner and report generator

Usage:
  souqposture init [--force]
  souqposture scan --domain example.com --authorised-by "CISO" --authorisation-ref "SEC-2026-014"
  souqposture scan --repo ./path/to/repo --offline
  souqposture scan --scope .souqposture.yaml --format html,pdf,md,json
  souqposture report --input findings.json --out souqposture-report
  souqposture version

Only scan systems you own or have written permission to assess.
`)
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite an existing .souqposture.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := ".souqposture.yaml"
	if !*force {
		if _, err := os.Stat(path); err == nil {
			fmt.Printf("%s already exists; use --force to overwrite.\n", path)
			return 0
		}
	}
	if err := os.WriteFile(path, []byte(scopeTemplate), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write config:", err)
		return 2
	}
	fmt.Printf("Created %s\n\nEdit domains/repos, then run:\n  souqposture scan --scope %s\n", path, path)
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var domains, repos, excludes multiFlag
	fs.Var(&domains, "domain", "domain to scan (repeatable or comma-separated)")
	fs.Var(&repos, "repo", "path to a local repository to scan (repeatable or comma-separated)")
	fs.Var(&excludes, "exclude", "path or file name to exclude from repository scans (repeatable)")
	scopePath := fs.String("scope", ".souqposture.yaml", "path to scope config file")
	image := fs.String("image", "", "container image to scan with trivy")
	offline := fs.Bool("offline", false, "disable live network lookups")
	allowPrivate := fs.Bool("allow-private", false, "allow scanning loopback/private hosts (test labs only)")
	authorisedBy := fs.String("authorised-by", "", "person or role authorising the scan")
	authRef := fs.String("authorisation-ref", "", "authorisation reference or ticket")
	org := fs.String("org", "", "organisation name")
	brand := fs.String("brand", "", "report brand name")
	out := fs.String("out", "", "output directory")
	formats := fs.String("format", "", "comma-separated formats: html,pdf,md,json,sarif")
	failOn := fs.String("fail-on", "", "exit 1 if a finding at or above this severity is found")
	quiet := fs.Bool("quiet", false, "suppress progress output")
	noColor := fs.Bool("no-color", false, "disable colour output (accepted for compatibility)")
	_ = noColor
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := config{}
	cfgLoaded := false
	if strings.TrimSpace(*scopePath) != "" {
		if data, err := os.ReadFile(*scopePath); err == nil {
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				fmt.Fprintf(os.Stderr, "parse %s: %v\n", *scopePath, err)
				return 2
			}
			cfgLoaded = true
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", *scopePath, err)
			return 2
		}
	}

	if len(domains) > 0 {
		cfg.Domains = domains
	}
	if len(repos) > 0 {
		cfg.Repos = repos
	}
	if len(excludes) > 0 {
		cfg.Exclude = append(cfg.Exclude, excludes...)
	}
	if *image != "" {
		cfg.Image = *image
	}
	if *offline {
		cfg.Offline = true
	}
	if *allowPrivate {
		cfg.AllowPrivate = true
	}
	if *authorisedBy != "" {
		cfg.AuthorisedBy = *authorisedBy
	}
	if *authRef != "" {
		cfg.AuthorisationRef = *authRef
	}
	if *org != "" {
		cfg.Organisation = *org
	}
	if *brand != "" {
		cfg.Brand = *brand
	}
	if *out != "" {
		cfg.Output = *out
	}
	if *formats != "" {
		cfg.Formats = report.ParseFormats(*formats)
	}
	if *failOn != "" {
		cfg.FailOn = *failOn
	}
	if len(cfg.Formats) == 0 {
		cfg.Formats = []string{"html", "pdf", "md", "json"}
	}
	if cfg.Output == "" {
		cfg.Output = "souqposture-report"
	}
	if len(cfg.Domains) == 0 && len(cfg.Repos) == 0 && cfg.Image == "" {
		fmt.Fprintln(os.Stderr, "no targets. Pass --domain, --repo, --image, or create .souqposture.yaml with souqposture init.")
		if cfgLoaded {
			fmt.Fprintf(os.Stderr, "Loaded %s but it has no targets.\n", *scopePath)
		}
		return 2
	}

	normalisedDomains := []string{}
	for _, d := range cfg.Domains {
		nd, err := normaliseDomain(d)
		if err != nil {
			fmt.Fprintf(os.Stderr, "domain %q: %v\n", d, err)
			return 2
		}
		normalisedDomains = append(normalisedDomains, nd)
	}
	cfg.Domains = normalisedDomains

	if len(cfg.Domains) > 0 {
		if strings.TrimSpace(cfg.AuthorisedBy) == "" || strings.TrimSpace(cfg.AuthorisationRef) == "" {
			fmt.Fprintln(os.Stderr, "network scans require --authorised-by and --authorisation-ref (or set them in the scope file).")
			fmt.Fprintln(os.Stderr, "Only scan domains you own or have written permission to test.")
			return 2
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scanner, err := engines.New(engines.Options{
		Domains:          cfg.Domains,
		Repos:            cfg.Repos,
		Image:            cfg.Image,
		Offline:          cfg.Offline,
		AllowPrivate:     cfg.AllowPrivate,
		AuthorisedBy:     cfg.AuthorisedBy,
		AuthorisationRef: cfg.AuthorisationRef,
		Organisation:     cfg.Organisation,
		Brand:            cfg.Brand,
		Exclusions:       cfg.Exclude,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "initialise scanner:", err)
		return 2
	}
	if !*quiet {
		fmt.Printf("Souq Posture %s — passive scan\n", engines.ToolVersion)
		fmt.Printf("Targets: %s\n", strings.Join(append(append([]string{}, cfg.Domains...), cfg.Repos...), ", "))
		if cfg.Image != "" {
			fmt.Printf("Image: %s\n", cfg.Image)
		}
		if cfg.AuthorisedBy != "" {
			fmt.Printf("Authorised by: %s (%s)\n", cfg.AuthorisedBy, cfg.AuthorisationRef)
		}
	}
	rep, err := scanner.Run(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan failed:", err)
		return 2
	}
	paths, err := report.WriteAll(cfg.Output, rep, cfg.Formats, cfg.Brand)
	if err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		return 2
	}
	if !*quiet {
		fmt.Printf("Grade: %s — %s\n", rep.Summary.Grade, model.GradeDescription(rep.Summary.Grade))
		fmt.Printf("Findings: %d (critical %d, high %d, medium %d, low %d, info %d)\n", rep.Summary.Total, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Info)
		keys := make([]string, 0, len(paths))
		for k := range paths {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("Wrote %s: %s\n", k, paths[k])
		}
	}
	if cfg.FailOn != "" {
		threshold := model.ParseSeverity(cfg.FailOn)
		if strings.TrimSpace(cfg.FailOn) != "" && !isSeverityName(cfg.FailOn) {
			fmt.Fprintf(os.Stderr, "invalid --fail-on severity %q\n", cfg.FailOn)
			return 2
		}
		maxRank := 0
		for _, f := range rep.Findings {
			if f.Severity.Rank() > maxRank {
				maxRank = f.Severity.Rank()
			}
		}
		if maxRank >= threshold.Rank() {
			return 1
		}
	}
	return 0
}

func cmdReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	input := fs.String("input", "findings.json", "path to findings JSON produced by scan")
	out := fs.String("out", "souqposture-report", "output directory")
	formats := fs.String("format", "html,pdf,md,json,sarif", "comma-separated formats")
	brand := fs.String("brand", "", "brand name for the report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", *input, err)
		return 2
	}
	var rep model.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		fmt.Fprintf(os.Stderr, "parse %s: %v\n", *input, err)
		return 2
	}
	if *brand != "" {
		rep.Meta.Brand = *brand
	}
	paths, err := report.WriteAll(*out, &rep, report.ParseFormats(*formats), *brand)
	if err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		return 2
	}
	for k, p := range paths {
		fmt.Printf("Wrote %s: %s\n", k, p)
	}
	return 0
}

func normaliseDomain(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty domain")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", err
		}
		raw = u.Host
	} else if strings.ContainsAny(raw, "/?#") {
		u, err := url.Parse("https://" + raw)
		if err != nil {
			return "", err
		}
		raw = u.Host
	}
	if h, _, err := splitHostPort(raw); err == nil {
		raw = h
	}
	raw = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if raw == "" || strings.ContainsAny(raw, " /\\@") {
		return "", errors.New("invalid domain")
	}
	return raw, nil
}

func splitHostPort(s string) (string, string, error) {
	u, err := url.Parse("https://" + s)
	if err != nil {
		return "", "", err
	}
	return u.Hostname(), u.Port(), nil
}

func isSeverityName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return true
	}
	return false
}
