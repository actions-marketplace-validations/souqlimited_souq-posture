package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	rulepacks "github.com/souqlimited/souq-posture/rules"
	"gopkg.in/yaml.v3"
)

type Detection struct {
	Type           string   `yaml:"type"`
	Pattern        string   `yaml:"pattern"`
	Keywords       []string `yaml:"keywords"`
	RequireKeyword bool     `yaml:"require_keyword"`
	Header         string   `yaml:"header"`
	ValuePattern   string   `yaml:"value_pattern"`
	Days           int      `yaml:"days"`
	WeakVersions   []string `yaml:"weak_versions"`
}

type Rule struct {
	ID           string              `yaml:"id"`
	Title        string              `yaml:"title"`
	Category     string              `yaml:"category"`
	Severity     string              `yaml:"severity"`
	Confidence   string              `yaml:"confidence"`
	Description  string              `yaml:"description"`
	WhyItMatters string              `yaml:"why_it_matters"`
	Remediation  string              `yaml:"remediation"`
	Effort       string              `yaml:"effort"`
	Owner        string              `yaml:"owner"`
	References   []string            `yaml:"references"`
	Mappings     map[string][]string `yaml:"mappings"`
	Detection    Detection           `yaml:"detection"`
	Builtin      bool                `yaml:"-"`
}

type Pack struct {
	Version string `yaml:"version"`
	Name    string `yaml:"name"`
	Rules   []Rule `yaml:"rules"`
}

type Catalog struct {
	Rules   map[string]Rule
	Order   []string
	Version string
	regex   map[string]*regexp.Regexp
	valueRe map[string]*regexp.Regexp
}

var packFiles = []string{"nigerian-pii.yaml", "headers.yaml", "tls.yaml"}

func Load() (*Catalog, error) {
	c := &Catalog{
		Rules:   map[string]Rule{},
		regex:   map[string]*regexp.Regexp{},
		valueRe: map[string]*regexp.Regexp{},
	}
	versions := []string{}
	for _, name := range packFiles {
		data, err := rulepacks.FS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read rule pack %s: %w", name, err)
		}
		var p Pack
		if err := yaml.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parse rule pack %s: %w", name, err)
		}
		if p.Version != "" {
			versions = append(versions, p.Version)
		}
		for _, r := range p.Rules {
			if r.ID == "" {
				return nil, fmt.Errorf("rule in %s has no id", name)
			}
			if _, exists := c.Rules[r.ID]; exists {
				return nil, fmt.Errorf("duplicate rule id %s", r.ID)
			}
			if err := c.register(r); err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
		}
	}
	for _, r := range builtinRules() {
		if _, exists := c.Rules[r.ID]; exists {
			return nil, fmt.Errorf("builtin rule %s collides with a pack rule", r.ID)
		}
		r.Builtin = true
		if err := c.register(r); err != nil {
			return nil, fmt.Errorf("builtin rule %s: %w", r.ID, err)
		}
	}
	sort.Strings(c.Order)
	if len(versions) > 0 {
		c.Version = versions[0]
	} else {
		c.Version = "builtin"
	}
	return c, nil
}

func (c *Catalog) register(r Rule) error {
	if r.Detection.Type == "regex" || r.Detection.Type == "labeled_regex" {
		if r.Detection.Pattern == "" {
			return fmt.Errorf("regex rule missing pattern")
		}
		re, err := regexp.Compile(r.Detection.Pattern)
		if err != nil {
			return fmt.Errorf("compile pattern: %w", err)
		}
		c.regex[r.ID] = re
	}
	if r.Detection.ValuePattern != "" {
		re, err := regexp.Compile(r.Detection.ValuePattern)
		if err != nil {
			return fmt.Errorf("compile value pattern: %w", err)
		}
		c.valueRe[r.ID] = re
	}
	c.Rules[r.ID] = r
	c.Order = append(c.Order, r.ID)
	return nil
}

func (c *Catalog) Lookup(id string) (Rule, bool) {
	r, ok := c.Rules[id]
	return r, ok
}

func (c *Catalog) Regex(id string) *regexp.Regexp {
	return c.regex[id]
}

func (c *Catalog) ValueRegex(id string) *regexp.Regexp {
	return c.valueRe[id]
}

func (c *Catalog) RulesByCategory(category string) []Rule {
	out := []Rule{}
	for _, id := range c.Order {
		r := c.Rules[id]
		if strings.EqualFold(r.Category, category) {
			out = append(out, r)
		}
	}
	return out
}

func builtinRules() []Rule {
	base := func(id, title, category, severity, confidence, description, why, remediation string, refs ...string) Rule {
		return Rule{
			ID:           id,
			Title:        title,
			Category:     category,
			Severity:     severity,
			Confidence:   confidence,
			Description:  description,
			WhyItMatters: why,
			Remediation:  remediation,
			Effort:       "low",
			Owner:        "Engineering",
			References:   refs,
			Builtin:      true,
		}
	}
	rules := []Rule{
		base("EMAIL-SPF-MISSING", "SPF record missing", "Email", "medium", "high",
			"The domain has no SPF record to say which servers may send email for it.",
			"Without SPF, attackers can spoof your domain and phishing messages are more likely to reach customers.",
			"Publish a valid SPF record listing only approved sending services and end with -all after monitoring.",
			"RFC 7208", "OWASP Email Security"),
		base("EMAIL-SPF-WEAK", "SPF policy is not strict", "Email", "medium", "high",
			"The SPF record ends in ~all or ?all rather than -all.",
			"A soft fail allows unauthorised senders to deliver spoofed mail.",
			"Confirm all legitimate senders, then change the SPF policy to -all.",
			"RFC 7208"),
		base("EMAIL-DMARC-MISSING", "DMARC record missing", "Email", "high", "high",
			"The domain has no DMARC policy at _dmarc.",
			"Without DMARC, receivers cannot apply a policy when SPF and DKIM fail, so spoofed email reaches customers.",
			"Publish a DMARC record starting with p=none for monitoring, then move to p=quarantine and p=reject.",
			"RFC 7489"),
		base("EMAIL-DMARC-NONE", "DMARC policy is monitoring only", "Email", "medium", "high",
			"The DMARC record uses p=none, which asks receivers to take no action on failing mail.",
			"Monitoring is useful, but p=none does not stop spoofed messages from reaching customers.",
			"Review DMARC reports and tighten the policy to quarantine then reject.",
			"RFC 7489"),
		base("EMAIL-DKIM-NOT-FOUND", "DKIM selector not discovered", "Email", "low", "medium",
			"No DKIM public key was found at common selectors for the domain.",
			"Without DKIM, a receiving mail server cannot verify that a message was authorised by the domain.",
			"Confirm DKIM is signed by your mail provider and publish the selector record. If a non-common selector is used, document it.",
			"RFC 6376"),
		base("EMAIL-DNSSEC-MISSING", "DNSSEC not enabled for the domain", "Email", "low", "medium",
			"No DNSKEY record was returned for the domain.",
			"DNSSEC protects DNS answers from tampering, which supports mail and domain trust.",
			"Enable DNSSEC at the registrar and DNS provider and monitor chain validity.",
			"NIST SP 800-81"),
		base("EMAIL-MTA-STS-MISSING", "MTA-STS not configured", "Email", "info", "medium",
			"No _mta-sts TXT record was found.",
			"MTA-STS enforces TLS for inbound mail delivery and helps stop downgrade attacks.",
			"Publish _mta-sts and a policy at https://mta-sts.<domain>/.well-known/mta-sts.txt.",
			"RFC 8461"),
		base("EMAIL-TLS-RPT-MISSING", "SMTP TLS reporting not configured", "Email", "info", "medium",
			"No _smtp._tls TXT record was found.",
			"TLS-RPT gives visibility of delivery TLS failures.",
			"Publish a _smtp._tls TXT record pointing to a reporting mailbox you monitor.",
			"RFC 8460"),
		base("DOMAIN-EXPIRY-SOON", "Domain registration expires soon", "Exposure", "medium", "high",
			"The domain registration expires within the next 90 days.",
			"An expired domain can be taken over, taking email and services with it.",
			"Renew the domain early, enable auto-renew and registrar lock, and monitor expiry.",
			"ICANN registrar best practice"),
		base("EXPOSURE-INTERESTING-SUBDOMAIN", "Non-production subdomain publicly discoverable", "Exposure", "low", "medium",
			"A subdomain with a development, staging, admin or internal name was found in certificate transparency logs.",
			"Staging and admin systems often have weaker controls than production and widen the attack surface.",
			"Confirm the host is intended to be public, protect it with authentication and network controls, or remove the DNS record.",
			"OWASP Attack Surface Analysis"),
		base("EXPOSURE-DANGLING-CNAME", "Dangling CNAME points to an unclaimed target", "Exposure", "high", "medium",
			"A subdomain has a CNAME whose target does not resolve.",
			"An attacker can often claim the target and serve content under your domain.",
			"Remove the stale CNAME or claim the target service and verify ownership.",
			"OWASP Subdomain Takeover"),
		base("EXPOSURE-PUBLIC-BUCKET", "Public cloud storage bucket listing exposed", "Exposure", "high", "high",
			"A cloud storage bucket name derived from the domain returned a public listing.",
			"Public buckets leak customer files, backups, documents and credentials.",
			"Block public access, remove the listing permission, review access logs and classify the data exposed.",
			"CIS Cloud Controls"),
		base("WEB-DIRECTORY-LISTING", "Directory listing enabled", "Web", "medium", "high",
			"The web server returned a directory index listing.",
			"Directory listings reveal files and backups that were never meant to be browsed.",
			"Disable autoindex and return 403 or 404 for directories without an index file.",
			"OWASP Testing Guide"),
		base("WEB-NO-HTTPS", "HTTPS not available or failed", "TLS", "high", "medium",
			"An HTTPS connection to the domain failed.",
			"Traffic without HTTPS can be intercepted or modified and customers cannot trust the site.",
			"Install a valid certificate, serve HTTPS on 443 and redirect HTTP to HTTPS.",
			"OWASP Transport Layer Security"),
		base("WEB-EXPOSED-ENV", "Environment file exposed", "Web", "high", "high",
			"A public path returned content that looks like a .env file.",
			"Environment files commonly contain database passwords, API keys and signing secrets.",
			"Remove the file from the web root, rotate exposed secrets and block dotfiles at the proxy.",
			"OWASP Sensitive Data Exposure"),
		base("WEB-EXPOSED-GIT", "Git configuration exposed", "Web", "high", "high",
			"A public path returned a Git config file.",
			"The repository may be downloadable and its history may contain secrets or source code.",
			"Remove .git from the web root and block dotfiles at the proxy.",
			"OWASP Sensitive Data Exposure"),
		base("WEB-EXPOSED-BACKUP", "Backup or configuration file exposed", "Web", "medium", "medium",
			"A public path returned a backup, archive or configuration file.",
			"Backups often contain source code, database dumps or credentials.",
			"Remove the file, rotate any secrets it contained and block backup extensions at the proxy.",
			"OWASP Testing Guide"),
		base("WEB-EXPOSED-DEBUG", "Debug or management endpoint exposed", "Web", "medium", "medium",
			"A public path returned a debug, status or management endpoint.",
			"Debug endpoints leak environment details and sometimes allow configuration changes.",
			"Restrict the endpoint to internal networks or authorised staff and disable it in production.",
			"OWASP Testing Guide"),
		base("TLS-UNAVAILABLE", "TLS handshake failed", "TLS", "medium", "medium",
			"A TLS connection could not be established to the host.",
			"A failed TLS handshake prevents encrypted access and may indicate a broken certificate or protocol configuration.",
			"Check certificate validity, supported protocols and the load balancer listener, then retest from an external network.",
			"OWASP Transport Layer Security"),
		base("DEP-VULN", "Dependency with known vulnerability", "Dependencies", "high", "high",
			"A pinned dependency version matches a published vulnerability advisory.",
			"Known vulnerable packages are a common entry point for attackers.",
			"Upgrade to a fixed version or apply mitigation, and add dependency scanning to the build pipeline.",
			"OWASP Dependency-Check", "OSV"),
		base("CONT-VULN", "Container package vulnerability", "Containers", "high", "high",
			"A package in the scanned container image matches a published vulnerability advisory.",
			"Vulnerable system and application packages inside a container can be exploited from the network or through the application.",
			"Rebuild the image from a patched base, update the affected package and add image scanning to the build pipeline.",
			"OWASP Dependency-Check", "OSV"),
		base("IAC-TF-PUBLIC-STORAGE", "Public storage ACL in Terraform", "IaC", "high", "high",
			"A Terraform resource sets a public storage ACL.",
			"Public storage buckets have been behind several customer data leaks.",
			"Use private ACLs and bucket policies, enable public access block and review existing objects.",
			"CIS Cloud Controls"),
		base("IAC-TF-PUBLIC-DB", "Publicly accessible database in Terraform", "IaC", "high", "high",
			"A Terraform database resource sets publicly_accessible to true.",
			"Databases reachable from the internet are scanned and attacked continuously.",
			"Set publicly_accessible to false, place the database in a private subnet and restrict security groups.",
			"CIS Cloud Controls"),
		base("IAC-TF-ENCRYPTION-OFF", "Encryption disabled in Terraform", "IaC", "medium", "high",
			"A Terraform resource explicitly disables encryption at rest.",
			"Unencrypted storage exposes data if disks, snapshots or buckets are accessed or leaked.",
			"Enable encryption at rest with the appropriate key management service.",
			"CIS Cloud Controls"),
		base("IAC-OPEN-INGRESS", "Open ingress rule in infrastructure code", "IaC", "high", "medium",
			"Infrastructure code allows ingress from 0.0.0.0/0.",
			"Open ingress exposes services to the whole internet and is often exploited.",
			"Restrict the CIDR to known networks, use a VPN or bastion, and limit ports.",
			"CIS Cloud Controls"),
		base("IAC-K8S-PRIVILEGED", "Privileged container in Kubernetes manifest", "IaC", "high", "high",
			"A Kubernetes workload sets privileged: true.",
			"A privileged container can escape to the node and compromise other workloads.",
			"Remove privileged mode, set allowPrivilegeEscalation false, drop capabilities and run as non-root.",
			"Kubernetes Pod Security Standards"),
		base("IAC-K8S-HOST-NAMESPACE", "Host namespace enabled in Kubernetes", "IaC", "high", "high",
			"A Kubernetes workload uses hostNetwork, hostPID or hostIPC.",
			"Host namespaces expose node processes and traffic to the container.",
			"Remove host namespace settings unless strictly required and document any exception.",
			"Kubernetes Pod Security Standards"),
		base("IAC-K8S-LATEST-TAG", "Container image uses latest tag", "IaC", "low", "medium",
			"A Kubernetes workload references an image with the :latest tag.",
			"Unpinned images make deployments unpredictable and weaken supply-chain control.",
			"Pin images to an immutable version or digest.",
			"Kubernetes Pod Security Standards"),
		base("IAC-COMPOSE-PRIVILEGED", "Privileged container in Docker Compose", "IaC", "high", "high",
			"A Compose service sets privileged: true.",
			"A privileged container has broad access to the host and weakens isolation.",
			"Remove privileged mode and grant only the specific capabilities or devices the service needs.",
			"CIS Docker Benchmark"),
		base("IAC-COMPOSE-HOST-NETWORK", "Host network mode in Docker Compose", "IaC", "high", "high",
			"A service sets network_mode: host.",
			"Host networking removes isolation and can expose host services.",
			"Remove host network mode and publish only required ports bound to specific interfaces.",
			"CIS Docker Benchmark"),
		base("IAC-COMPOSE-DOCKER-SOCKET", "Docker socket mounted in a container", "IaC", "high", "high",
			"A container mounts /var/run/docker.sock.",
			"Access to the Docker socket allows control of the host and other containers.",
			"Remove the socket mount or use a restricted proxy with limited API access.",
			"CIS Docker Benchmark"),
		base("IAC-COMPOSE-CAP-SYS-ADMIN", "SYS_ADMIN capability granted to a container", "IaC", "high", "high",
			"A container is granted the SYS_ADMIN capability.",
			"SYS_ADMIN is close to root on the host and breaks container isolation.",
			"Drop all capabilities and add only the specific capability required.",
			"CIS Docker Benchmark"),
		base("IAC-CFN-PUBLIC", "Public access setting in CloudFormation", "IaC", "high", "medium",
			"A CloudFormation template sets a resource to public access or public read.",
			"Public cloud resources can expose data and services to the internet.",
			"Set public access to false or remove public ACLs and use least privilege policies.",
			"CIS Cloud Controls"),
	}
	return rules
}
