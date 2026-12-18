package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type PublicBucket struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	URL      string `json:"url"`
}

type DNSInfo struct {
	Domain         string
	TXT            []string
	SPF            string
	DMARC          string
	DKIMFound      bool
	DKIMSelector   string
	DNSSECKnown    bool
	DNSSEC         bool
	MTASTS         bool
	TLSRPT         bool
	Expiry         *time.Time
	RDAPError      string
	Subdomains     []string
	SubdomainError string
	DanglingCNAMEs []string
	PublicBuckets  []PublicBucket
}

var dkimSelectors = []string{"default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim"}

func CollectDNS(ctx context.Context, domain string, hc *HTTPClient) DNSInfo {
	info := DNSInfo{Domain: domain}

	if txts, err := net.DefaultResolver.LookupTXT(ctx, domain); err == nil {
		info.TXT = txts
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				info.SPF = t
				break
			}
		}
	}

	if txts, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				info.DMARC = t
				break
			}
		}
	}

	for _, sel := range dkimSelectors {
		host := sel + "._domainkey." + domain
		if txts, err := net.DefaultResolver.LookupTXT(ctx, host); err == nil {
			for _, t := range txts {
				low := strings.ToLower(t)
				if strings.Contains(low, "v=dkim1") || strings.Contains(low, "p=") {
					info.DKIMFound = true
					info.DKIMSelector = sel
					break
				}
			}
		}
		if info.DKIMFound {
			break
		}
	}

	if txts, err := net.DefaultResolver.LookupTXT(ctx, "_mta-sts."+domain); err == nil && len(txts) > 0 {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
				info.MTASTS = true
			}
		}
	}
	if txts, err := net.DefaultResolver.LookupTXT(ctx, "_smtp._tls."+domain); err == nil && len(txts) > 0 {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=tlsrptv1") {
				info.TLSRPT = true
			}
		}
	}

	if keys, err := queryDNSKeys(domain); err == nil {
		info.DNSSECKnown = true
		info.DNSSEC = len(keys) > 0
	}

	expiry, err := lookupRDAPExpiry(ctx, hc, domain)
	if err != nil {
		info.RDAPError = err.Error()
	} else {
		info.Expiry = expiry
	}

	subs, err := lookupSubdomains(ctx, hc, domain)
	if err != nil {
		info.SubdomainError = err.Error()
	} else {
		info.Subdomains = subs
	}

	for _, sub := range subs {
		if len(info.DanglingCNAMEs) >= 5 {
			break
		}
		cname, err := net.DefaultResolver.LookupCNAME(ctx, sub)
		if err != nil {
			continue
		}
		cname = strings.TrimSuffix(cname, ".")
		if cname == "" || strings.EqualFold(cname, sub) {
			continue
		}
		if _, err := net.DefaultResolver.LookupHost(ctx, cname); err != nil {
			info.DanglingCNAMEs = append(info.DanglingCNAMEs, sub+" -> "+cname)
		}
	}

	info.PublicBuckets = checkPublicBuckets(ctx, hc, domain)
	return info
}

func queryDNSKeys(domain string) ([]*dns.DNSKEY, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	servers := []string{}
	if err == nil {
		for _, s := range cfg.Servers {
			servers = append(servers, net.JoinHostPort(s, cfg.Port))
		}
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeDNSKEY)
	msg.RecursionDesired = true
	c := &dns.Client{Timeout: 4 * time.Second}
	var lastErr error
	for _, server := range servers {
		r, _, err := c.Exchange(msg, server)
		if err != nil {
			lastErr = err
			continue
		}
		out := []*dns.DNSKEY{}
		for _, ans := range r.Answer {
			if k, ok := ans.(*dns.DNSKEY); ok {
				out = append(out, k)
			}
		}
		return out, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no resolver available")
	}
	return nil, lastErr
}

func lookupRDAPExpiry(ctx context.Context, hc *HTTPClient, domain string) (*time.Time, error) {
	res, err := hc.Get(ctx, "https://rdap.org/domain/"+domain, nil)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("rdap status %d", res.StatusCode)
	}
	var payload struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		return nil, err
	}
	for _, ev := range payload.Events {
		if strings.EqualFold(ev.Action, "expiration") {
			t, err := time.Parse(time.RFC3339, ev.Date)
			if err == nil {
				return &t, nil
			}
		}
	}
	return nil, fmt.Errorf("no expiration event in RDAP response")
}

func lookupSubdomains(ctx context.Context, hc *HTTPClient, domain string) ([]string, error) {
	res, err := hc.Get(ctx, "https://crt.sh/?q=%25."+domain+"&output=json", nil)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh status %d", res.StatusCode)
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(res.Body, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	suffix := "." + strings.ToLower(domain)
	for _, row := range rows {
		for _, name := range strings.Split(row.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "*.")))
			if name == "" || (!strings.HasSuffix(name, suffix) && name != strings.ToLower(domain)) {
				continue
			}
			if !validHostname(name) {
				continue
			}
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > 60 {
		out = out[:60]
	}
	return out, nil
}

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$`)

func validHostname(h string) bool {
	return len(h) <= 253 && hostnameRe.MatchString(h)
}

func checkPublicBuckets(ctx context.Context, hc *HTTPClient, domain string) []PublicBucket {
	base := strings.ReplaceAll(strings.ToLower(domain), ".", "-")
	if base == "" || len(base) > 40 {
		return nil
	}
	suffixes := []string{"", "-backup", "-dev", "-staging", "-assets", "-data", "-test"}
	out := []PublicBucket{}
	for _, suffix := range suffixes {
		name := strings.ToLower(base + suffix)
		if !hostnameRe.MatchString(name+".example") && !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`).MatchString(name) {
			continue
		}
		checks := []struct {
			provider string
			url      string
			marker   string
		}{
			{"s3", "https://" + name + ".s3.amazonaws.com/?list-type=2", "<ListBucketResult"},
			{"gcs", "https://storage.googleapis.com/storage/v1/b/" + name + "/o", "\"items\""},
			{"azure", "https://" + name + ".blob.core.windows.net/?comp=list", "<EnumerationResults"},
		}
		for _, c := range checks {
			res, err := hc.Get(ctx, c.url, nil)
			if err != nil {
				continue
			}
			if res.StatusCode == 200 && strings.Contains(string(res.Body), c.marker) {
				out = append(out, PublicBucket{Provider: c.provider, Name: name, URL: c.url})
			}
		}
	}
	return out
}
