package httpclientpool

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		name   string
		scheme string
		host   string
		want   string
	}{
		// No port
		{"http no port", "http", "example.com", "example.com"},
		{"https no port", "https", "example.com", "example.com"},

		// Default ports stripped
		{"http default port 80", "http", "example.com:80", "example.com"},
		{"https default port 443", "https", "example.com:443", "example.com"},

		// Non-default ports preserved
		{"http non-default port", "http", "example.com:8080", "example.com:8080"},
		{"https non-default port", "https", "example.com:8443", "example.com:8443"},

		// Cross-scheme default ports preserved (443 is not default for http)
		{"http with port 443", "http", "example.com:443", "example.com:443"},
		{"https with port 80", "https", "example.com:80", "example.com:80"},

		// IP addresses
		{"ipv4 no port", "http", "127.0.0.1", "127.0.0.1"},
		{"ipv4 default port", "http", "127.0.0.1:80", "127.0.0.1"},
		{"ipv4 non-default port", "http", "127.0.0.1:8080", "127.0.0.1:8080"},
		{"ipv4 https default port", "https", "10.0.0.1:443", "10.0.0.1"},

		// IPv6 addresses
		{"ipv6 no port", "http", "[::1]", "[::1]"},
		{"ipv6 default port http", "http", "[::1]:80", "[::1]"},
		{"ipv6 default port https", "https", "[::1]:443", "[::1]"},
		{"ipv6 non-default port", "https", "[::1]:8443", "[::1]:8443"},
		{"ipv6 full address default port", "http", "[2001:db8::1]:80", "[2001:db8::1]"},
		{"ipv6 full address non-default", "http", "[2001:db8::1]:9090", "[2001:db8::1]:9090"},

		// Empty host
		{"empty host", "http", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := &url.URL{Scheme: tt.scheme, Host: tt.host}
			got := normalizeHost(u)
			if got != tt.want {
				t.Errorf("normalizeHost(%s://%s) = %q, want %q", tt.scheme, tt.host, got, tt.want)
			}
		})
	}
}

func TestFollowSameHostRedirectWithPort(t *testing.T) {
	tests := []struct {
		name        string
		oldURL      string
		newURL      string
		shouldAllow bool
	}{
		// Basic same host
		{"same host no port", "http://example.com/a", "http://example.com/b", true},
		{"same host same path", "http://example.com/a", "http://example.com/a", true},

		// Default port normalization (the bug from #4685)
		{"old has :80 new does not", "http://example.com:80/a", "http://example.com/b", true},
		{"new has :80 old does not", "http://example.com/a", "http://example.com:80/b", true},
		{"both have :80", "http://example.com:80/a", "http://example.com:80/b", true},
		{"old has :443 new does not https", "https://example.com:443/a", "https://example.com/b", true},
		{"new has :443 old does not https", "https://example.com/a", "https://example.com:443/b", true},
		{"both have :443 https", "https://example.com:443/a", "https://example.com:443/b", true},

		// Relative redirect (host carried from original request)
		{"relative redirect same host", "http://example.com/a", "http://example.com/target", true},

		// IP address with default port
		{"ip old has :80 new does not", "http://127.0.0.1:80/a", "http://127.0.0.1/b", true},
		{"ip new has :80 old does not", "http://127.0.0.1/a", "http://127.0.0.1:80/b", true},
		{"ip both no port", "http://127.0.0.1/a", "http://127.0.0.1/b", true},

		// Different hosts should be blocked
		{"different host", "http://example.com/a", "http://other.com/b", false},
		{"different host with port", "http://example.com:80/a", "http://other.com:80/b", false},
		{"different ip", "http://127.0.0.1/a", "http://127.0.0.2/b", false},

		// Non-default ports
		{"same non-default port", "http://example.com:8080/a", "http://example.com:8080/b", true},
		{"different non-default port", "http://example.com:8080/a", "http://example.com:9090/b", false},
		{"non-default vs no port", "http://example.com:8080/a", "http://example.com/b", false},
		{"no port vs non-default", "http://example.com/a", "http://example.com:8080/b", false},

		// Cross-scheme port (443 on http is non-default, should not strip)
		{"http port 443 vs no port", "http://example.com:443/a", "http://example.com/b", false},
		{"https port 80 vs no port", "https://example.com:80/a", "https://example.com/b", false},

		// IPv6
		{"ipv6 same host", "http://[::1]/a", "http://[::1]/b", true},
		{"ipv6 default port normalization", "http://[::1]:80/a", "http://[::1]/b", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFn := makeCheckRedirectFunc(FollowSameHostRedirect, 10)
			oldReq, _ := http.NewRequest("GET", tt.oldURL, nil)
			newReq, _ := http.NewRequest("GET", tt.newURL, nil)
			err := checkFn(newReq, []*http.Request{oldReq})
			allowed := err == nil
			if allowed != tt.shouldAllow {
				t.Errorf("redirect from %q to %q: allowed=%v, want %v", tt.oldURL, tt.newURL, allowed, tt.shouldAllow)
			}
		})
	}
}

func TestFollowSameHostRedirectViaHost(t *testing.T) {
	// When via[0].Host is set (e.g. Host header override), it takes precedence over URL.Host
	checkFn := makeCheckRedirectFunc(FollowSameHostRedirect, 10)

	oldReq, _ := http.NewRequest("GET", "http://proxy.internal/a", nil)
	oldReq.Host = "example.com"
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err := checkFn(newReq, []*http.Request{oldReq})
	if err != nil {
		t.Errorf("redirect should be allowed when via[0].Host matches new host, got err: %v", err)
	}

	// Mismatch: via[0].Host differs from redirect target
	oldReq2, _ := http.NewRequest("GET", "http://proxy.internal/a", nil)
	oldReq2.Host = "other.com"
	newReq2, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err = checkFn(newReq2, []*http.Request{oldReq2})
	if err == nil {
		t.Errorf("redirect should be blocked when via[0].Host differs from new host")
	}
}

func TestDontFollowRedirect(t *testing.T) {
	checkFn := makeCheckRedirectFunc(DontFollowRedirect, 10)
	oldReq, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err := checkFn(newReq, []*http.Request{oldReq})
	if err != http.ErrUseLastResponse {
		t.Errorf("DontFollowRedirect should always return ErrUseLastResponse, got: %v", err)
	}
}

func TestFollowAllRedirect(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowAllRedirect, 10)

	// Same host
	oldReq, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)
	if err := checkFn(newReq, []*http.Request{oldReq}); err != nil {
		t.Errorf("FollowAllRedirect should allow same host redirect, got: %v", err)
	}

	// Different host
	oldReq2, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq2, _ := http.NewRequest("GET", "http://other.com/b", nil)
	if err := checkFn(newReq2, []*http.Request{oldReq2}); err != nil {
		t.Errorf("FollowAllRedirect should allow cross-host redirect, got: %v", err)
	}
}

func TestFollowSameSchemeRedirect(t *testing.T) {
	tests := []struct {
		name        string
		oldURL      string
		newURL      string
		shouldAllow bool
	}{
		// same scheme should be allowed
		{"http to http", "http://example.com/a", "http://example.com/b", true},
		{"https to https", "https://example.com/a", "https://example.com/b", true},
		{"http to http different host", "http://example.com/a", "http://other.com/b", true},
		{"https to https different host", "https://example.com/a", "https://other.com/b", true},

		// cross-scheme should be blocked
		{"http to https", "http://example.com/a", "https://example.com/b", false},
		{"https to http", "https://example.com/a", "http://example.com/b", false},
		{"http to https different host", "http://example.com/a", "https://other.com/b", false},
		{"https to http different host", "https://example.com/a", "http://other.com/b", false},

		// same scheme with ports
		{"http with port to http", "http://example.com:8080/a", "http://example.com:9090/b", true},
		{"https with port to https", "https://example.com:8443/a", "https://example.com:443/b", true},
		{"http with port to https", "http://example.com:80/a", "https://example.com:443/b", false},

		// ipv4
		{"ipv4 http to http", "http://127.0.0.1/a", "http://127.0.0.1/b", true},
		{"ipv4 http to https", "http://127.0.0.1/a", "https://127.0.0.1/b", false},

		// ipv6
		{"ipv6 https to https", "https://[::1]/a", "https://[::1]/b", true},
		{"ipv6 https to http", "https://[::1]/a", "http://[::1]/b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 10)
			oldReq, _ := http.NewRequest("GET", tt.oldURL, nil)
			newReq, _ := http.NewRequest("GET", tt.newURL, nil)
			err := checkFn(newReq, []*http.Request{oldReq})
			allowed := err == nil
			if allowed != tt.shouldAllow {
				t.Errorf("redirect from %q to %q: allowed=%v, want %v", tt.oldURL, tt.newURL, allowed, tt.shouldAllow)
			}
		})
	}
}

func TestFollowSameSchemeRedirectChain(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 10)

	// multi-hop chain within same scheme should work
	req1, _ := http.NewRequest("GET", "http://example.com/a", nil)
	req2, _ := http.NewRequest("GET", "http://example.com/b", nil)
	req3, _ := http.NewRequest("GET", "http://example.com/c", nil)
	err := checkFn(req3, []*http.Request{req1, req2})
	if err != nil {
		t.Errorf("same-scheme redirect chain should be allowed, got: %v", err)
	}

	// chain where last hop changes scheme should be blocked
	req4, _ := http.NewRequest("GET", "https://example.com/d", nil)
	err = checkFn(req4, []*http.Request{req1, req2})
	if err == nil {
		t.Errorf("cross-scheme redirect at end of chain should be blocked")
	}
}

func TestFollowSameSchemeRedirectMaxRedirects(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 2)

	req, _ := http.NewRequest("GET", "http://example.com/c", nil)
	via := make([]*http.Request, 3)
	for i := range via {
		via[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn(req, via); err == nil {
		t.Errorf("should block after exceeding maxRedirects=2 with 3 via requests")
	}
}

func TestMaxRedirects(t *testing.T) {
	// Exceeding explicit max
	checkFn := makeCheckRedirectFunc(FollowAllRedirect, 2)
	req, _ := http.NewRequest("GET", "http://example.com/c", nil)
	via := make([]*http.Request, 3)
	for i := range via {
		via[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn(req, via); err == nil {
		t.Errorf("should block after exceeding maxRedirects=2 with 3 via requests")
	}

	// Within explicit max
	checkFn2 := makeCheckRedirectFunc(FollowAllRedirect, 5)
	via2 := make([]*http.Request, 3)
	for i := range via2 {
		via2[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn2(req, via2); err != nil {
		t.Errorf("should allow within maxRedirects=5 with 3 via requests, got: %v", err)
	}

	// maxRedirects=0 uses default (10)
	checkFn3 := makeCheckRedirectFunc(FollowAllRedirect, 0)
	via3 := make([]*http.Request, 11)
	for i := range via3 {
		via3[i], _ = http.NewRequest("GET", "http://example.com/x", nil)
	}
	if err := checkFn3(req, via3); err == nil {
		t.Errorf("should block after exceeding default maxRedirects (10) with 11 via requests")
	}

	via4 := make([]*http.Request, 9)
	for i := range via4 {
		via4[i], _ = http.NewRequest("GET", "http://example.com/x", nil)
	}
	if err := checkFn3(req, via4); err != nil {
		t.Errorf("should allow within default maxRedirects (10) with 9 via requests, got: %v", err)
	}
}

func startTestSOCKS5(t *testing.T, hostMap map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestSOCKS5(c, hostMap)
		}
	}()
	return ln.Addr().String()
}

func handleTestSOCKS5(client net.Conn, hostMap map[string]string) {
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(client, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(client, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(client, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(client, l); err != nil {
			return
		}
		domain := make([]byte, int(l[0]))
		if _, err := io.ReadFull(client, domain); err != nil {
			return
		}
		host = string(domain)
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(client, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	if mapped, ok := hostMap[host]; ok {
		host = mapped
	}

	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = upstream.Close() }()
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, portBuf[0], portBuf[1]}
	if _, err := client.Write(reply); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go pipe(upstream, client)
	go pipe(client, upstream)
	wg.Wait()
}

func startTestSNIHTTPSServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func TestSocks5DialTLSContextSNIIsolationAndRace(t *testing.T) {
	echoSNI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sni := ""
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		_, _ = w.Write([]byte(sni))
	})

	addrB := startTestSNIHTTPSServer(t, echoSNI)
	_, portB, err := net.SplitHostPort(addrB)
	require.NoError(t, err)

	var serverASNIs sync.Map
	addrA := startTestSNIHTTPSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			serverASNIs.Store(r.URL.Path, r.TLS.ServerName)
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://host-b.test:"+portB+"/final", http.StatusFound)
			return
		}
		echoSNI(w, r)
	}))
	_, portA, err := net.SplitHostPort(addrA)
	require.NoError(t, err)

	socksAddr := startTestSOCKS5(t, map[string]string{
		"host-a.test": "127.0.0.1",
		"host-b.test": "127.0.0.1",
	})

	newSocksClient := func(t *testing.T, sni string) *retryablehttp.Client {
		t.Helper()
		opts := types.DefaultOptions()
		opts.SetExecutionID(t.Name())
		opts.AliveSocksProxy = "socks5://" + socksAddr
		opts.SNI = sni
		opts.Retries = 0
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
		c, err := Get(opts, &Configuration{RedirectFlow: FollowAllRedirect, MaxRedirects: 2}, "")
		require.NoError(t, err)
		return c
	}

	doGET := func(t *testing.T, c *retryablehttp.Client, ctx context.Context, rawURL string) string {
		t.Helper()
		req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		resp, err := c.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(body)
	}

	t.Run("cross-host redirect sends target host SNI", func(t *testing.T) {
		opts := types.DefaultOptions()
		opts.SetExecutionID(t.Name())
		opts.AliveSocksProxy = "socks5://" + socksAddr
		opts.Retries = 0
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
		c, err := Get(opts, &Configuration{RedirectFlow: FollowAllRedirect, MaxRedirects: 2}, "host-a.test")
		require.NoError(t, err)

		got := doGET(t, c, context.Background(), "https://host-a.test:"+portA+"/redirect")
		gotA, ok := serverASNIs.Load("/redirect")
		require.True(t, ok)
		require.Equal(t, "host-a.test", gotA)
		require.Equal(t, "host-b.test", got)
	})

	t.Run("honors fastdialer.SniName without mutating shared config", func(t *testing.T) {
		c := newSocksClient(t, "")
		ctx := context.WithValue(context.Background(), fastdialer.SniName, "override.sni.test")
		require.Equal(t, "override.sni.test", doGET(t, c, ctx, "https://host-b.test:"+portB+"/override"))
		require.Equal(t, "host-a.test", doGET(t, c, context.Background(), "https://host-a.test:"+portA+"/after"))
	})

	t.Run("preserves configured CLI SNI and allows context override", func(t *testing.T) {
		c := newSocksClient(t, "global.sni.test")
		require.Equal(t, "global.sni.test", doGET(t, c, context.Background(), "https://host-b.test:"+portB+"/cli"))
		c.HTTPClient.CloseIdleConnections()
		ctx := context.WithValue(context.Background(), fastdialer.SniName, "ctx.sni.test")
		require.Equal(t, "ctx.sni.test", doGET(t, c, ctx, "https://host-b.test:"+portB+"/ctx"))
		require.Equal(t, "global.sni.test", doGET(t, c, context.Background(), "https://host-a.test:"+portA+"/cli2"))
	})

	t.Run("concurrent dials do not race on tlsConfig.ServerName", func(t *testing.T) {
		c := newSocksClient(t, "")
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				if idx%2 == 0 {
					assert.Equal(t, "host-a.test", doGET(t, c, context.Background(), "https://host-a.test:"+portA+"/c"))
				} else {
					assert.Equal(t, "host-b.test", doGET(t, c, context.Background(), "https://host-b.test:"+portB+"/c"))
				}
			}(i)
		}
		close(start)
		wg.Wait()
	})
}

func TestDialSOCKS5TLSClosesConnOnSplitHostPortError(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})

	baseCfg := &tls.Config{InsecureSkipVerify: true}
	_, err := dialSOCKS5TLS(
		context.Background(),
		func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
		baseCfg,
		"tcp",
		"missing-port",
	)
	require.Error(t, err)
	require.Empty(t, baseCfg.ServerName)

	// Writing to the closed pipe peer must fail with io.ErrClosedPipe.
	_, writeErr := serverConn.Write([]byte("ping"))
	require.ErrorIs(t, writeErr, io.ErrClosedPipe)
}
