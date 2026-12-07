package engine

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

var errHeadlessPolicyBlocked = errors.New("blocked by network policy")
var lookupHeadlessIP = net.DefaultResolver.LookupIPAddr
var proxyTLSConfig = func(host string) *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host} }

// newHttpClient creates a new http client for headless communication with a timeout
func newHttpClient(options *types.Options) (*http.Client, error) {
	if options == nil {
		return nil, fmt.Errorf("options not initialized")
	}
	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	if dialers == nil || dialers.Fastdialer == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", options.ExecutionId)
	}
	// Set the base TLS configuration definition
	tlsConfig := &tls.Config{
		Renegotiation:      tls.RenegotiateOnceAsClient,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ClientSessionCache: tls.NewLRUClientSessionCache(1024),
	}

	if options.SNI != "" {
		tlsConfig.ServerName = options.SNI
	}

	// Add the client certificate authentication to the request if it's configured
	var err error
	tlsConfig, err = utils.AddConfiguredClientCertToRequest(tlsConfig, options)
	if err != nil {
		return nil, err
	}

	var proxyURL *url.URL
	tlsDialer := dialers.Fastdialer
	if options.AliveHttpProxy != "" {
		proxyURL, err = url.Parse(options.AliveHttpProxy)
		if err != nil || (!strings.EqualFold(proxyURL.Scheme, "http") && !strings.EqualFold(proxyURL.Scheme, "https")) || proxyURL.Hostname() == "" {
			return nil, fmt.Errorf("invalid http proxy url %q", options.AliveHttpProxy)
		}
		if dialers.HTTPProxyTunnelFastdialer == nil {
			return nil, fmt.Errorf("http proxy tunnel dialer not initialized for %s", options.ExecutionId)
		}
		tlsDialer = dialers.HTTPProxyTunnelFastdialer
	}
	// SOCKS proxies live on dialers.Fastdialer, keeping network policy checks on plain HTTP.
	transport := &http.Transport{
		ForceAttemptHTTP2: options.ForceAttemptHTTP2,
		DialContext:       dialers.Fastdialer.Dial,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if options.TlsImpersonate {
				return tlsDialer.DialTLSWithConfigImpersonate(ctx, network, addr, tlsConfig, impersonate.Random, nil)
			}
			if options.HasClientCertificates() || options.ForceAttemptHTTP2 {
				return tlsDialer.DialTLSWithConfig(ctx, network, addr, tlsConfig)
			}
			return tlsDialer.DialTLS(ctx, network, addr)
		},
		MaxIdleConns:        500,
		MaxIdleConnsPerHost: 500,
		MaxConnsPerHost:     500,
		TLSClientConfig:     tlsConfig,
	}
	if proxyURL != nil {
		// Dial the proxy directly so target policies (-lna/-eh) do not block a local proxy.
		proxyAddr, proxyDialer := net.JoinHostPort(proxyURL.Hostname(), defaultPort(proxyURL)), &net.Dialer{Timeout: options.GetTimeouts().DialTimeout}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.EqualFold(addr, proxyAddr) {
				return nil, fmt.Errorf("%w: direct dial to %s disallowed", errHeadlessPolicyBlocked, addr)
			}
			return proxyDialer.DialContext(ctx, network, addr)
		}
		if strings.EqualFold(proxyURL.Scheme, "https") {
			origDialTLS, proxyTLS := transport.DialTLSContext, &tls.Dialer{NetDialer: proxyDialer, Config: proxyTLSConfig(proxyURL.Hostname())}
			transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if ctx.Value(httpsProxyHopKey{}) != nil && strings.EqualFold(addr, proxyAddr) {
					return proxyTLS.DialContext(ctx, network, addr)
				}
				return origDialTLS(ctx, network, addr)
			}
		}
		transport.Proxy = func(req *http.Request) (*url.URL, error) {
			if strings.EqualFold(req.URL.Scheme, "https") {
				return nil, nil
			}
			return proxyURL, nil
		}
	}
	var roundTripper http.RoundTripper = transport

	// TLS impersonation via utls advertises h2 in ALPN to mimic a real browser.
	// Since utls returns *utls.UConn (not *tls.Conn), Go's http.Transport can't
	// detect the negotiated protocol and tries HTTP/1.x on an h2 connection,
	// causing "malformed HTTP response" errors. We use http2.Transport directly
	// with utls dialing to properly handle h2 connections (see #6360).
	if options.TlsImpersonate {
		// utls conns are not *tls.Conn, so http.Transport speaks HTTP/1 on an h2 session.
		// http2.Transport is deprecated in x/net 0.59, and it is still the dial that keeps h2. See #6360.
		roundTripper = &http2.Transport{ //nolint:staticcheck // SA1019
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) { //nolint:staticcheck // SA1019
				return tlsDialer.DialTLSWithConfigImpersonate(ctx, network, addr, tlsConfig, impersonate.Random, nil)
			},
			TLSClientConfig:    tlsConfig, //nolint:staticcheck // SA1019
			AllowHTTP:          false,     //nolint:staticcheck // SA1019
			DisableCompression: false,     //nolint:staticcheck // SA1019
		}
	}
	if proxyURL != nil {
		roundTripper = &policyProxyRoundTripper{base: roundTripper, executionID: options.ExecutionId, httpsProxy: strings.EqualFold(proxyURL.Scheme, "https")}
	}

	// Leave Jar nil on the shared client; routingRuleHandler binds a per-page jar.
	httpclient := &http.Client{
		Transport: roundTripper,
		Timeout:   time.Duration(options.Timeout*3) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// the browser should follow redirects not us
			return http.ErrUseLastResponse
		},
	}

	return httpclient, nil
}

func defaultPort(u *url.URL) string {
	if strings.EqualFold(u.Scheme, "https") {
		return cmp.Or(u.Port(), "443")
	}
	return cmp.Or(u.Port(), "80")
}

type httpsProxyHopKey struct{}

type policyProxyRoundTripper struct {
	base        http.RoundTripper
	executionID string
	httpsProxy  bool
}

// RoundTrip enforces network policy and pins domain targets to validated IPs.
func (rt *policyProxyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	pinnedIP, err := validateHeadlessRequestURL(req.Context(), rt.executionID, req.URL)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(req.URL.Scheme, "http") {
		if pinnedIP == "" {
			return rt.base.RoundTrip(req)
		}
		return rt.base.RoundTrip(req.Clone(context.WithValue(req.Context(), fastdialer.IP, pinnedIP)))
	}
	ctx := req.Context()
	if rt.httpsProxy {
		ctx = context.WithValue(ctx, httpsProxyHopKey{}, struct{}{})
	}
	if pinnedIP == "" {
		return rt.base.RoundTrip(req.Clone(ctx))
	}
	cloned := req.Clone(ctx)
	cloned.Host = cmp.Or(cloned.Host, req.URL.Host)
	pinnedHostPort := net.JoinHostPort(pinnedIP, defaultPort(req.URL))
	cloned.URL.Host = pinnedHostPort
	// net/http Request.write uses r.Host unless URL.Opaque is set; Scheme="http" + Opaque="//ip:port/path" pins the proxy URI.
	cloned.URL.Opaque = "//" + pinnedHostPort + cmp.Or(req.URL.EscapedPath(), "/")
	return rt.base.RoundTrip(cloned)
}

// validateHeadlessRequestURL validates HTTP(S) scheme and network policy, returning a pinned IP for domains.
func validateHeadlessRequestURL(ctx context.Context, executionID string, reqURL *url.URL) (string, error) {
	if reqURL == nil || reqURL.Hostname() == "" || !slices.Contains([]string{"http", "https"}, strings.ToLower(reqURL.Scheme)) {
		return "", fmt.Errorf("%w: invalid request URL", errHeadlessPolicyBlocked)
	}
	hostname := reqURL.Hostname()
	canonHost, canonHostPort := protocolstate.CanonicalizeHost(hostname), protocolstate.CanonicalizeHost(reqURL.Host)
	dialers := protocolstate.GetDialersWithId(executionID)
	if dialers == nil {
		return "", fmt.Errorf("%w: dialers not initialized for %s", errHeadlessPolicyBlocked, executionID)
	}
	dialers.Lock()
	np, excluded, restrictLNA := dialers.NetworkPolicy, append([]string(nil), dialers.ExcludeTargets...), dialers.RestrictLocalNetworkAccess
	dialers.Unlock()
	if np == nil {
		return "", fmt.Errorf("%w: host %s", errHeadlessPolicyBlocked, reqURL.Host)
	}
	hasRestrictions := restrictLNA || len(excluded) > 0 || (np.Options != nil && (len(np.Options.DenyList) > 0 || len(np.Options.AllowList) > 0))
	isExcluded := func(c ...string) bool {
		return slices.ContainsFunc(excluded, func(ex string) bool {
			ex = protocolstate.CanonicalizeHost(strings.TrimSpace(ex))
			return ex != "" && slices.ContainsFunc(c, func(s string) bool { return s != "" && strings.EqualFold(s, ex) })
		})
	}
	if isExcluded(reqURL.Host, canonHostPort, hostname, canonHost) || !np.Validate(hostname) || !np.Validate(canonHost) {
		return "", fmt.Errorf("%w: host %s", errHeadlessPolicyBlocked, reqURL.Host)
	}
	if _, err := netip.ParseAddr(canonHost); err == nil || !hasRestrictions {
		return "", nil
	}
	lookupCtx, cancel := context.WithTimeout(cmp.Or(ctx, context.Background()), 5*time.Second)
	defer cancel()
	ips, err := lookupHeadlessIP(lookupCtx, canonHost)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("%w: host %s could not be resolved", errHeadlessPolicyBlocked, reqURL.Host)
	}
	var chosen string
	for _, ip := range ips {
		canonIP := protocolstate.CanonicalizeHost(ip.IP.String())
		if isExcluded(canonIP, net.JoinHostPort(canonIP, defaultPort(reqURL))) || !np.Validate(canonIP) {
			return "", fmt.Errorf("%w: host %s resolves to blocked IP %s", errHeadlessPolicyBlocked, reqURL.Host, canonIP)
		}
		chosen = cmp.Or(chosen, canonIP)
	}
	return chosen, nil
}
