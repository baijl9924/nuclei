package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

func initTestPolicy(t *testing.T, opts *types.Options) *types.Options {
	t.Helper()
	opts.ExecutionId = fmt.Sprintf("headless-test-%d", time.Now().UnixNano())
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	return opts
}

func TestNewHttpClient_ProxyPolicyAndDNSPinning(t *testing.T) {
	var targetHits, blockedHits, proxyHits, socksHits atomic.Int32
	targetFn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(r.URL.RawQuery))
	})
	target, tlsTarget := httptest.NewServer(targetFn), httptest.NewTLSServer(targetFn)
	relay := func(a, b net.Conn) {
		go func() { _, _ = io.Copy(b, a); _ = b.Close() }()
		_, _ = io.Copy(a, b)
		_ = a.Close()
	}
	listen := func(addr string, fn func(net.Conn)) string {
		ln, err := net.Listen("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for c, e := ln.Accept(); e == nil; c, e = ln.Accept() {
				go fn(c)
			}
		}()
		return ln.Addr().String()
	}
	blockedAddr := listen("127.0.0.2:0", func(c net.Conn) { blockedHits.Add(1); _ = c.Close() })
	socksAddr := listen("127.0.0.1:0", func(c net.Conn) {
		defer func() { _ = c.Close() }()
		socksHits.Add(1)
		b := make([]byte, 10)
		if _, e := io.ReadFull(c, b[:3]); e == nil && b[0] == 5 {
			_, _ = c.Write([]byte{5, 0})
			if _, e := io.ReadFull(c, b); e == nil && b[1] == 1 && b[3] == 1 {
				if r, e := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", net.IP(b[4:8]), int(b[8])<<8|int(b[9])), 3*time.Second); e == nil {
					_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
					relay(c, r)
				}
			}
		}
	})
	get := func(c *http.Client, u string) (int, string, error) {
		resp, err := c.Get(u)
		if resp == nil {
			return 0, "", err
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b), err
	}
	for _, lna := range []bool{true, false} {
		c, err := newHttpClient(initTestPolicy(t, &types.Options{Timeout: 5, AliveSocksProxy: "socks5://" + socksAddr, RestrictLocalNetworkAccess: lna}))
		require.NoError(t, err)
		code, _, err := get(c, target.URL)
		require.True(t, c.Jar == nil && (err != nil) == lna && (lna || code == http.StatusOK))
	}
	require.Equal(t, [2]int32{1, 1}, [2]int32{targetHits.Load(), socksHits.Load()})
	seenReq := make(chan [2]string, 6)
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.Method == http.MethodConnect {
			seenReq <- [2]string{http.MethodConnect, r.Host}
			if up, err := net.DialTimeout("tcp", r.Host, 3*time.Second); err == nil {
				if cl, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_, _ = cl.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
					go relay(cl, up)
					return
				}
				_ = up.Close()
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		seenReq <- [2]string{r.RequestURI, r.URL.Host}
		if r.URL.Hostname() == "rebind.test" {
			r.URL.Host = blockedAddr
		}
		if resp, err := http.DefaultTransport.RoundTrip(r); err == nil {
			_, _ = io.Copy(w, resp.Body)
			_ = resp.Body.Close()
		}
	})
	httpProxy, httpsProxy := httptest.NewServer(proxyHandler), httptest.NewTLSServer(proxyHandler)
	t.Cleanup(func() { target.Close(); tlsTarget.Close(); httpProxy.Close(); httpsProxy.Close() })
	origLookup, origProxyTLS := lookupHeadlessIP, proxyTLSConfig
	t.Cleanup(func() { lookupHeadlessIP, proxyTLSConfig = origLookup, origProxyTLS })
	lookupHeadlessIP = func(_ context.Context, h string) ([]net.IPAddr, error) {
		return map[string][]net.IPAddr{"rebind.test": {{IP: net.ParseIP("127.0.0.1")}}, "dual.test": {{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("127.0.0.2")}}}[h], nil
	}
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	_, tlsPort, _ := net.SplitHostPort(tlsTarget.Listener.Addr().String())
	uc, err := newHttpClient(initTestPolicy(t, &types.Options{Timeout: 5, AliveHttpProxy: httpsProxy.URL}))
	require.NoError(t, err)
	_, _, err = get(uc, target.URL)
	require.Error(t, err)
	rootCAs := httpsProxy.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	proxyTLSConfig = func(host string) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: rootCAs}
	}
	for _, pURL := range []string{httpProxy.URL, httpsProxy.URL} {
		opts := initTestPolicy(t, &types.Options{Timeout: 5, AliveHttpProxy: pURL, ExcludeTargets: []string{"127.0.0.2"}})
		c, err := newHttpClient(opts)
		require.NoError(t, err)
		for _, u := range []string{"http://" + blockedAddr, "http://dual.test:80/", "https://dual.test:443/"} {
			_, _, err = get(c, u)
			require.Error(t, err)
		}
		code, body, err := get(c, fmt.Sprintf("http://rebind.test:%s/pin?q=1", port))
		require.NoError(t, err)
		require.Equal(t, [2]any{http.StatusOK, "q=1"}, [2]any{code, body})
		require.Equal(t, [2]string{fmt.Sprintf("http://%s/pin?q=1", target.Listener.Addr().String()), target.Listener.Addr().String()}, <-seenReq)
		if pURL == httpProxy.URL {
			code, body, err = get(c, fmt.Sprintf("https://rebind.test:%s/pin?q=2", tlsPort))
			require.NoError(t, err)
			require.Equal(t, [2]any{http.StatusOK, "q=2"}, [2]any{code, body})
			require.Equal(t, [2]string{http.MethodConnect, tlsTarget.Listener.Addr().String()}, <-seenReq)
		}
	}
	require.Equal(t, [2]int32{3, 0}, [2]int32{proxyHits.Load(), blockedHits.Load()})
	noTunnel := initTestPolicy(t, &types.Options{Timeout: 5})
	for _, bad := range []string{"://bad", "http://:8080", httpProxy.URL} {
		_, err = newHttpClient(&types.Options{ExecutionId: noTunnel.ExecutionId, AliveHttpProxy: bad})
		require.Error(t, err)
	}
}

func TestBrowserGetHTTPClientAndValidateURL(t *testing.T) {
	missingID := fmt.Sprintf("missing-%d", time.Now().UnixNano())
	b := &Browser{options: &types.Options{ExecutionId: missingID}}
	c1, err1 := b.getHTTPClient()
	require.True(t, err1 != nil && c1 == nil)
	_, missingErr := validateHeadlessRequestURL(context.Background(), missingID, &url.URL{Scheme: "https", Host: "93.184.216.34:443", Path: "/ok"})
	require.ErrorIs(t, missingErr, errHeadlessPolicyBlocked)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { c, err := b.getHTTPClient(); require.ErrorIs(t, err, err1); require.Nil(t, c) })
	}
	wg.Wait()
	execID := initTestPolicy(t, &types.Options{RestrictLocalNetworkAccess: true, ExcludeTargets: []string{"excluded.example", "93.184.216.10:8443"}}).ExecutionId
	for raw, wantErr := range map[string]bool{
		"file:///etc/hosts": true, "ftp://93.184.216.34/a": true, "chrome://settings": true, "http:///path": true,
		"http://127.0.0.1:8080/": true, "http://[::ffff:127.0.0.1]:8080/": true,
		"https://sub.excluded.example/": true, "https://93.184.216.10:8443/": true, "https://93.184.216.34:443/ok": false,
	} {
		u, _ := url.Parse(raw)
		_, err := validateHeadlessRequestURL(context.Background(), execID, u)
		require.Equal(t, wantErr, err != nil, raw)
	}
}

func TestRoutingRuleHandler_HijackAndNativePreFlight(t *testing.T) {
	var blockedHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/blocked":
			blockedHits.Add(1)
		case "/set":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "page-a-secret", Path: "/"})
			_, _ = fmt.Fprintln(w, "<html><body>set</body></html>")
		default:
			_, _ = fmt.Fprintf(w, "<html><body>cookie=%s</body></html>", r.Header.Get("Cookie"))
		}
	}))
	defer srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedURL, _ := "http://"+ln.Addr().String()+"/probe", ln.Close()
	allowOpts, lnaOpts := &types.Options{AllowLocalFileAccess: true}, initTestPolicy(t, &types.Options{RestrictLocalNetworkAccess: true})
	require.NoError(t, protocolstate.Init(allowOpts))
	act := func(at ActionType, d map[string]string) *Action {
		return &Action{ActionType: ActionTypeHolder{ActionType: at}, Data: d}
	}
	nav := act(ActionNavigate, map[string]string{"url": "{{BaseURL}}"})
	run := func(u string, jar *cookiejar.Jar, acts []*Action, opts *Options) (ActionData, *Page, error) {
		inst, err := sharedBrowser.NewInstance()
		require.NoError(t, err)
		t.Cleanup(func() { _ = inst.Close() })
		in := contextargs.NewWithInput(context.Background(), u)
		if jar != nil {
			in.CookieJar = jar
		}
		data, page, err := inst.Run(in, acts, nil, opts)
		if page != nil {
			t.Cleanup(page.Close)
		}
		return data, page, err
	}
	failActs := []*Action{act(ActionSetBody, map[string]string{"part": "response", "body": "<html>ok</html>"}), nav}
	for u, o := range map[string]*types.Options{closedURL: allowOpts, srv.URL + "/blocked": lnaOpts} {
		var navResp *http.Response
		data, _, err := run(u, nil, failActs, &Options{Timeout: 10 * time.Second, Options: o, OnNavigationResponse: func(r *http.Response) { navResp = r }})
		require.True(t, err != nil && navResp == nil && data["status_code"] == nil)
	}
	require.Zero(t, blockedHits.Load())
	hdrActs := []*Action{act(ActionSetHeader, map[string]string{"part": "request", "key": "X-Test", "value": "1"}), nav, act(ActionWaitLoad, nil)}
	fetch := func(path string, jar *cookiejar.Jar, disable bool) string {
		_, page, err := run(srv.URL+path, jar, hdrActs, &Options{Timeout: 15 * time.Second, DisableCookie: disable, Options: allowOpts})
		require.NoError(t, err)
		return strings.TrimSpace(page.Page().MustElement("body").MustText())
	}
	jarA, _ := cookiejar.New(nil)
	jarB, _ := cookiejar.New(nil)
	u, _ := url.Parse(srv.URL)
	require.True(t, fetch("/set", jarA, false) == "set" && len(jarA.Cookies(u)) > 0)
	require.True(t, !strings.Contains(fetch("/echo", jarB, false), "page-a-secret") && len(jarB.Cookies(u)) == 0 && !strings.Contains(fetch("/echo", jarA, true), "page-a-secret"))
	checkNative := func(o *types.Options, target string, st int, want ...string) {
		c := &recCDP{}
		p := &Page{page: rod.New().Client(c).PageFromSession("s1"), options: &Options{Options: o}, mutex: &sync.RWMutex{}}
		ev := &proto.FetchRequestPaused{RequestID: "r1", Request: &proto.NetworkRequest{Method: "GET", URL: target}}
		if st > 0 {
			ev.ResponseStatusCode, ev.ResponseStatusText = &st, "OK"
		}
		require.True(t, (p.routingRuleHandlerNative(ev) != nil) == (want[0] == "Fetch.failRequest") && (len(p.History) == 1) == (st > 0))
		require.Equal(t, want, c.methods)
	}
	checkNative(lnaOpts, "http://127.0.0.1:8080/secret", 0, "Fetch.failRequest")
	checkNative(lnaOpts, "file:///etc/hosts", 0, "Fetch.failRequest")
	checkNative(allowOpts, "http://127.0.0.1:8080/ok", 0, "Fetch.continueRequest")
	checkNative(allowOpts, "http://127.0.0.1:8080/ok", http.StatusOK, "Fetch.getResponseBody", "Fetch.continueRequest")
}

type recCDP struct{ methods []string }

func (*recCDP) Event() <-chan *cdp.Event { return nil }
func (c *recCDP) Call(_ context.Context, _, m string, _ any) ([]byte, error) {
	c.methods = append(c.methods, m)
	return []byte(`{"body":"ok"}`), nil
}
