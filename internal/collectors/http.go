package collectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	UserAgent    = "SouqPosture/0.1 (+https://souqlimited.org)"
	maxBodyBytes = 2 << 20
)

type HTTPResult struct {
	URL        string
	StatusCode int
	Headers    http.Header
	Body       []byte
}

type HTTPClient struct {
	hc    *http.Client
	delay time.Duration
	mu    sync.Mutex
	last  time.Time
}

func NewHTTPClient(timeout time.Duration) *HTTPClient {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &HTTPClient{
		hc: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				return nil
			},
		},
		delay: 150 * time.Millisecond,
	}
}

func (c *HTTPClient) wait(ctx context.Context) error {
	c.mu.Lock()
	if !c.last.IsZero() {
		if wait := c.delay - time.Since(c.last); wait > 0 {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			c.mu.Lock()
		}
	}
	c.last = time.Now()
	c.mu.Unlock()
	return nil
}

func (c *HTTPClient) Get(ctx context.Context, rawurl string, headers map[string]string) (HTTPResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return HTTPResult{}, err
	}
	req.Header.Set("Accept", "*/*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.doRequest(ctx, req)
}

func newJSONPost(rawurl string, body []byte) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, rawurl, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (c *HTTPClient) doRequest(ctx context.Context, req *http.Request) (HTTPResult, error) {
	if err := c.wait(ctx); err != nil {
		return HTTPResult{}, err
	}
	req = req.WithContext(ctx)
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", UserAgent)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return HTTPResult{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	res := HTTPResult{URL: req.URL.String(), StatusCode: resp.StatusCode, Headers: resp.Header, Body: body}
	if err != nil {
		return res, err
	}
	return res, nil
}

// ValidatePublicHost refuses loopback and private addresses to reduce the
// chance of accidental or malicious scanning of internal infrastructure.
func ValidatePublicHost(ctx context.Context, host string, allowPrivate bool) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("empty host")
	}
	if strings.ContainsAny(host, " /\\") {
		return errors.New("invalid host")
	}
	if allowPrivate {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return errors.New("localhost is not allowed without --allow-private")
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if !isPublicIP(ip) {
			return fmt.Errorf("%s is a private or loopback address; use --allow-private to override", host)
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, ipAddr := range ips {
		if !isPublicIP(ipAddr.IP) {
			return fmt.Errorf("%s resolves to private address %s; use --allow-private to override", host, ipAddr.IP)
		}
	}
	return nil
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return true
}
