package collectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"time"
)

type TLSInfo struct {
	Supported     bool
	Error         string
	NotBefore     time.Time
	NotAfter      time.Time
	Issuer        string
	Subject       string
	DNSNames      []string
	Version       string
	WeakVersions  []string
	HostnameValid bool
	Trusted       bool
	VerifyError   string
}

func InspectTLS(ctx context.Context, host string, port int) TLSInfo {
	if port <= 0 {
		port = 443
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	info := TLSInfo{}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config: &tls.Config{
			InsecureSkipVerify: true, // inspection only; trust is evaluated separately
			ServerName:         host,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		info.Error = "unexpected connection type"
		return info
	}
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		info.Error = err.Error()
		return info
	}
	info.Supported = true
	state := tlsConn.ConnectionState()
	info.Version = tlsVersionName(state.Version)
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.NotBefore = cert.NotBefore
		info.NotAfter = cert.NotAfter
		info.Issuer = cert.Issuer.String()
		info.Subject = cert.Subject.String()
		info.DNSNames = cert.DNSNames
		info.HostnameValid = cert.VerifyHostname(host) == nil

		roots, _ := x509.SystemCertPool()
		opts := x509.VerifyOptions{DNSName: host, Roots: roots}
		if len(state.PeerCertificates) > 1 {
			inter := x509.NewCertPool()
			for _, c := range state.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			opts.Intermediates = inter
		}
		if _, err := cert.Verify(opts); err != nil {
			info.Trusted = false
			info.VerifyError = err.Error()
		} else {
			info.Trusted = true
		}
	}

	versions := []struct {
		version uint16
		name    string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
	}
	for _, v := range versions {
		if supportsVersion(ctx, addr, host, v.version) {
			info.WeakVersions = append(info.WeakVersions, v.name)
		}
	}
	return info
}

func supportsVersion(ctx context.Context, addr, host string, version uint16) bool {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 6 * time.Second},
		Config: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
			MinVersion:         version,
			MaxVersion:         version,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			return false
		}
	}
	return true
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}
