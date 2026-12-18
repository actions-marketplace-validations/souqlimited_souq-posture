package engines

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/souqlimited/souq-posture/internal/collectors"
	"github.com/souqlimited/souq-posture/internal/model"
)

var (
	interestingSubdomainRe = regexp.MustCompile(`(?i)(^|\.)(admin|dev|staging|test|uat|internal|jira|gitlab|jenkins|vpn|backup|old|api-docs|swagger)\.`)
	scriptSrcRe            = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	envSignatureRe         = regexp.MustCompile(`(?im)^\s*(APP_KEY|APP_SECRET|DB_PASSWORD|DATABASE_URL|SECRET_KEY|API_KEY|JWT_SECRET)\s*=`)
)

func (s *Scanner) scanDomain(ctx context.Context, domain string, rep *model.Report) error {
	dnsInfo := collectors.CollectDNS(ctx, domain, s.HTTP)
	if dnsInfo.RDAPError != "" {
		rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("RDAP expiry lookup failed for %s: %s", domain, dnsInfo.RDAPError))
	}
	if dnsInfo.SubdomainError != "" {
		rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("certificate transparency lookup failed for %s: %s", domain, dnsInfo.SubdomainError))
	}
	s.scanEmailAndExposure(domain, dnsInfo, rep)

	base := "https://" + domain
	res, err := s.HTTP.Get(ctx, base+"/", nil)
	if err != nil {
		httpRes, httpErr := s.HTTP.Get(ctx, "http://"+domain+"/", nil)
		if httpErr == nil {
			s.add(rep, "WEB-NO-HTTPS", base, "HTTPS request failed: "+err.Error())
			_ = httpRes
		} else {
			rep.Meta.Limitations = append(rep.Meta.Limitations, fmt.Sprintf("HTTPS and HTTP requests failed for %s: %v / %v", domain, err, httpErr))
		}
	} else {
		s.scanHTTPResponse(ctx, domain, base, res, rep)
	}

	tlsInfo := collectors.InspectTLS(ctx, domain, 443)
	s.scanTLS(domain, tlsInfo, rep)
	return nil
}

func (s *Scanner) scanEmailAndExposure(domain string, d collectors.DNSInfo, rep *model.Report) {
	spf := strings.TrimSpace(d.SPF)
	if spf == "" {
		s.add(rep, "EMAIL-SPF-MISSING", domain, "No TXT record beginning with v=spf1 was found.")
	} else {
		low := strings.ToLower(spf)
		if strings.HasSuffix(low, "~all") || strings.HasSuffix(low, "?all") || !strings.Contains(low, "-all") {
			s.add(rep, "EMAIL-SPF-WEAK", domain, "SPF record: "+spf)
		}
	}
	dmarc := strings.TrimSpace(d.DMARC)
	if dmarc == "" {
		s.add(rep, "EMAIL-DMARC-MISSING", domain, "No DMARC record was found at _dmarc."+domain+".")
	} else if strings.Contains(strings.ToLower(dmarc), "p=none") {
		s.add(rep, "EMAIL-DMARC-NONE", domain, "DMARC record: "+dmarc)
	}
	if !d.DKIMFound {
		s.add(rep, "EMAIL-DKIM-NOT-FOUND", domain, "No DKIM record found at common selectors (default, google, selector1, selector2, k1, s1, mail, dkim).")
	}
	if d.DNSSECKnown && !d.DNSSEC {
		s.add(rep, "EMAIL-DNSSEC-MISSING", domain, "No DNSKEY record was returned for "+domain+".")
	}
	if !d.MTASTS {
		s.add(rep, "EMAIL-MTA-STS-MISSING", domain, "No _mta-sts TXT record was found.")
	}
	if !d.TLSRPT {
		s.add(rep, "EMAIL-TLS-RPT-MISSING", domain, "No _smtp._tls TXT record was found.")
	}
	if d.Expiry != nil {
		days := time.Until(*d.Expiry).Hours() / 24
		sev := model.Severity("")
		if days < 0 {
			sev = model.SeverityCritical
		} else if days < 30 {
			sev = model.SeverityHigh
		} else if days < 90 {
			sev = model.SeverityMedium
		}
		if sev != "" {
			s.addSeverity(rep, "DOMAIN-EXPIRY-SOON", domain,
				fmt.Sprintf("Domain registration expires on %s (%.0f days remaining).", d.Expiry.Format("2006-01-02"), days), sev)
		}
	}
	interesting := 0
	for _, sub := range d.Subdomains {
		if interesting >= 10 {
			break
		}
		labels := strings.Split(strings.ToLower(sub), ".")
		if len(labels) < 3 {
			continue
		}
		if interestingSubdomainRe.MatchString(strings.Join(labels[:len(labels)-2], ".") + ".") {
			s.add(rep, "EXPOSURE-INTERESTING-SUBDOMAIN", sub, "Subdomain discovered in certificate transparency logs: "+sub)
			interesting++
		}
	}
	for _, dangling := range d.DanglingCNAMEs {
		s.add(rep, "EXPOSURE-DANGLING-CNAME", domain, "Dangling CNAME: "+dangling)
	}
	for _, b := range d.PublicBuckets {
		if f := s.add(rep, "EXPOSURE-PUBLIC-BUCKET", b.URL,
			fmt.Sprintf("%s bucket %s returned a public listing. The name is derived from the domain; confirm ownership before acting.", b.Provider, b.Name)); f != nil {
			f.Confidence = "low"
		}
	}
}

func (s *Scanner) scanHTTPResponse(ctx context.Context, domain, base string, res collectors.HTTPResult, rep *model.Report) {
	for _, id := range s.Rules.Order {
		r := s.Rules.Rules[id]
		switch r.Detection.Type {
		case "missing_header":
			if strings.EqualFold(r.Detection.Header, "X-Frame-Options") &&
				strings.Contains(strings.ToLower(res.Headers.Get("Content-Security-Policy")), "frame-ancestors") {
				continue
			}
			if strings.TrimSpace(res.Headers.Get(r.Detection.Header)) == "" {
				s.add(rep, r.ID, base, fmt.Sprintf("Response from %s did not include the %s header.", base, r.Detection.Header))
			}
		case "present_header":
			val := strings.TrimSpace(res.Headers.Get(r.Detection.Header))
			if val == "" {
				continue
			}
			if re := s.Rules.ValueRegex(r.ID); re == nil || re.MatchString(val) {
				s.add(rep, r.ID, base, fmt.Sprintf("%s: %s", r.Detection.Header, val))
			}
		case "cookie_flags":
			s.checkCookies(r.ID, base, res.Headers, rep)
		case "cors":
			s.checkCORS(r.ID, base, res.Headers, rep)
		}
	}

	body := string(res.Body)
	lowBody := strings.ToLower(body)
	if strings.Contains(lowBody, "<title>index of") || strings.Contains(lowBody, "index of /</h1>") {
		s.add(rep, "WEB-DIRECTORY-LISTING", base, "Response contains a directory index listing.")
	}
	s.checkExposedPaths(ctx, domain, base, rep)
	s.scanTextForRules(rep, base, body)
	s.scanLinkedScripts(ctx, domain, base, body, rep)
}

func (s *Scanner) checkCookies(ruleID, base string, headers http.Header, rep *model.Report) {
	seen := map[string]bool{}
	for _, raw := range headers.Values("Set-Cookie") {
		parts := strings.Split(raw, ";")
		if len(parts) == 0 {
			continue
		}
		name := strings.TrimSpace(strings.Split(parts[0], "=")[0])
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		low := strings.ToLower(raw)
		missing := []string{}
		if !strings.Contains(low, "; secure") && !strings.HasPrefix(low, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(low, "; httponly") && !strings.HasPrefix(low, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(low, "samesite=") {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			s.add(rep, ruleID, base, fmt.Sprintf("Cookie %s is missing: %s.", name, strings.Join(missing, ", ")))
		}
	}
}

func (s *Scanner) checkCORS(ruleID, base string, headers http.Header, rep *model.Report) {
	acao := strings.TrimSpace(headers.Get("Access-Control-Allow-Origin"))
	if acao == "" {
		return
	}
	acac := strings.EqualFold(strings.TrimSpace(headers.Get("Access-Control-Allow-Credentials")), "true")
	if strings.TrimSpace(acao) == "*" {
		evidence := "Access-Control-Allow-Origin: *"
		if acac {
			evidence += "; Access-Control-Allow-Credentials: true"
		}
		sev := model.SeverityMedium
		if acac {
			sev = model.SeverityHigh
		}
		s.addSeverity(rep, ruleID, base, evidence, sev)
	}
}

func (s *Scanner) checkExposedPaths(ctx context.Context, domain, base string, rep *model.Report) {
	type pathCheck struct {
		path   string
		ruleID string
		match  func(status int, headers http.Header, body string) bool
	}
	checks := []pathCheck{
		{"/.env", "WEB-EXPOSED-ENV", func(status int, _ http.Header, body string) bool {
			return status == 200 && envSignatureRe.MatchString(body)
		}},
		{"/.env.bak", "WEB-EXPOSED-ENV", func(status int, _ http.Header, body string) bool {
			return status == 200 && envSignatureRe.MatchString(body)
		}},
		{"/.git/config", "WEB-EXPOSED-GIT", func(status int, _ http.Header, body string) bool {
			return status == 200 && strings.Contains(body, "[core]") && strings.Contains(strings.ToLower(body), "repositoryformatversion")
		}},
		{"/backup.zip", "WEB-EXPOSED-BACKUP", func(status int, h http.Header, body string) bool {
			return status == 200 && (strings.HasPrefix(body, "PK") || strings.Contains(strings.ToLower(h.Get("Content-Type")), "zip"))
		}},
		{"/backup.sql", "WEB-EXPOSED-BACKUP", func(status int, _ http.Header, body string) bool {
			low := strings.ToLower(body)
			return status == 200 && (strings.Contains(low, "create table") || strings.Contains(low, "insert into"))
		}},
		{"/server-status", "WEB-EXPOSED-DEBUG", func(status int, _ http.Header, body string) bool {
			return status == 200 && strings.Contains(body, "Apache Server Status")
		}},
		{"/actuator/env", "WEB-EXPOSED-DEBUG", func(status int, _ http.Header, body string) bool {
			return status == 200 && strings.Contains(body, "propertySources")
		}},
		{"/debug/pprof/", "WEB-EXPOSED-DEBUG", func(status int, _ http.Header, body string) bool {
			return status == 200 && strings.Contains(body, "Types of profiles")
		}},
	}
	for _, chk := range checks {
		res, err := s.HTTP.Get(ctx, base+chk.path, nil)
		if err != nil {
			continue
		}
		if chk.match(res.StatusCode, res.Headers, string(res.Body)) {
			s.add(rep, chk.ruleID, base+chk.path, "The path returned content matching an exposed "+chk.path+" signature.")
		}
	}
}

func (s *Scanner) scanLinkedScripts(ctx context.Context, domain, base, body string, rep *model.Report) {
	baseURL, err := url.Parse(base + "/")
	if err != nil {
		return
	}
	seen := map[string]bool{}
	count := 0
	for _, m := range scriptSrcRe.FindAllStringSubmatch(body, 20) {
		if len(m) < 2 || count >= 5 {
			continue
		}
		ref := strings.TrimSpace(m[1])
		if ref == "" || strings.HasPrefix(strings.ToLower(ref), "data:") {
			continue
		}
		u, err := baseURL.Parse(ref)
		if err != nil {
			continue
		}
		if !strings.EqualFold(u.Hostname(), domain) && !strings.EqualFold(u.Hostname(), "www."+domain) {
			continue
		}
		u.Fragment = ""
		key := u.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		count++
		res, err := s.HTTP.Get(ctx, key, nil)
		if err != nil || res.StatusCode != 200 {
			continue
		}
		s.scanTextForRules(rep, key, string(res.Body))
	}
}

func (s *Scanner) scanTLS(domain string, t collectors.TLSInfo, rep *model.Report) {
	asset := "https://" + domain
	if !t.Supported {
		s.add(rep, "TLS-UNAVAILABLE", asset, "TLS handshake failed: "+t.Error)
		return
	}
	now := time.Now()
	for _, id := range s.Rules.Order {
		r := s.Rules.Rules[id]
		if !strings.EqualFold(r.Category, "TLS") {
			continue
		}
		switch r.Detection.Type {
		case "cert_expired":
			if now.After(t.NotAfter) {
				s.add(rep, r.ID, asset, "Certificate expired on "+t.NotAfter.Format(time.RFC3339))
			}
		case "cert_expiring":
			daysLeft := t.NotAfter.Sub(now).Hours() / 24
			if !now.After(t.NotAfter) && r.Detection.Days > 0 && daysLeft <= float64(r.Detection.Days) {
				s.add(rep, r.ID, asset, fmt.Sprintf("Certificate expires on %s (%.0f days remaining).", t.NotAfter.Format("2006-01-02"), daysLeft))
			}
		case "cert_hostname":
			if !t.HostnameValid {
				s.add(rep, r.ID, asset, "Certificate names do not include "+domain+"; certificate names: "+strings.Join(t.DNSNames, ", "))
			}
		case "cert_untrusted":
			if !t.Trusted {
				s.add(rep, r.ID, asset, "Certificate chain verification failed: "+t.VerifyError)
			}
		case "weak_tls_versions":
			accepted := []string{}
			for _, weak := range r.Detection.WeakVersions {
				for _, got := range t.WeakVersions {
					if strings.EqualFold(weak, got) {
						accepted = append(accepted, got)
					}
				}
			}
			if len(accepted) > 0 {
				s.add(rep, r.ID, asset, "Server accepted: "+strings.Join(accepted, ", ")+". Highest negotiated version: "+t.Version)
			}
		}
	}
}
