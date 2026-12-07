package protocolstate

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestIsValidHost(t *testing.T) {
	opts := &types.Options{
		ExecutionId: "test-exec-id",
	}

	np, err := networkpolicy.New(networkpolicy.Options{
		DenyList: []string{"127.0.0.1"},
	})
	require.NoError(t, err)

	d := &Dialers{
		NetworkPolicy:  np,
		ExcludeTargets: []string{"192.168.1.50"},
	}
	err = dialers.Set(opts.ExecutionId, d)
	require.NoError(t, err)
	defer dialers.Delete(opts.ExecutionId)

	// Allowed remote hosts
	require.True(t, isValidHost(opts, "http://example.com"))
	require.True(t, isValidHost(opts, "https://example.com"))
	require.True(t, isValidHost(opts, "ws://example.com:9999"))
	require.True(t, isValidHost(opts, "wss://example.com:9999"))

	// Blocked hosts (127.0.0.1 in DenyList)
	require.False(t, isValidHost(opts, "http://127.0.0.1:8080"))
	require.False(t, isValidHost(opts, "https://127.0.0.1:8443"))
	require.False(t, isValidHost(opts, "ws://127.0.0.1:9999"))
	require.False(t, isValidHost(opts, "wss://127.0.0.1:9999"))

	// Blocked IPv4-mapped IPv6 forms of 127.0.0.1
	require.False(t, isValidHost(opts, "http://[::ffff:127.0.0.1]:8080"))
	require.False(t, isValidHost(opts, "https://[::ffff:127.0.0.1]:8443"))
	require.False(t, isValidHost(opts, "http://[::ffff:7f00:1]:8080"))
	require.False(t, isValidHost(opts, "http://[0:0:0:0:0:ffff:127.0.0.1]:8080"))
	require.False(t, isValidHost(opts, "http://[0000:0000:0000:0000:0000:ffff:7f00:0001]:8080"))
	require.False(t, isValidHost(opts, "ws://[::ffff:127.0.0.1]:9999"))

	// Blocked hosts via ExcludeTargets (IPv4 and IPv4-mapped IPv6)
	require.False(t, isValidHost(opts, "http://192.168.1.50:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:192.168.1.50]:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:c0a8:132]:8080"))

	require.True(t, IsHostAllowed(opts.ExecutionId, "ws://example.com:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "ws://127.0.0.1:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "ws://[::ffff:127.0.0.1]:9999"))
	require.False(t, IsHostAllowed(opts.ExecutionId, "http://[::ffff:192.168.1.50]:8080"))
}

func TestIsHostAllowedMappedFormOfAllowListedIP(t *testing.T) {
	const executionID = "test-allow-mapped"
	opts := &types.Options{ExecutionId: executionID}

	np, err := networkpolicy.New(networkpolicy.Options{
		AllowList: []string{"203.0.113.10"},
		DenyList:  []string{"127.0.0.1"},
	})
	require.NoError(t, err)

	err = dialers.Set(executionID, &Dialers{NetworkPolicy: np})
	require.NoError(t, err)
	defer dialers.Delete(executionID)

	require.True(t, isValidHost(opts, "http://203.0.113.10"))
	require.True(t, isValidHost(opts, "http://[::ffff:203.0.113.10]"))
	require.True(t, isValidHost(opts, "http://[::ffff:cb00:710a]:8080"))
	require.False(t, isValidHost(opts, "http://[::ffff:127.0.0.1]"))
	require.False(t, isValidHost(opts, "http://198.51.100.1"))
}

func TestCanonicalizeHost_IPv4MappedIPv6(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":                               "127.0.0.1",
		"127.0.0.1:8080":                          "127.0.0.1:8080",
		"::ffff:127.0.0.1":                        "127.0.0.1",
		"[::ffff:127.0.0.1]":                      "127.0.0.1",
		"[::ffff:127.0.0.1]:8080":                 "127.0.0.1:8080",
		"::ffff:7f00:1":                           "127.0.0.1",
		"[::ffff:7f00:1]:8443":                    "127.0.0.1:8443",
		"0:0:0:0:0:ffff:127.0.0.1":                "127.0.0.1",
		"0000:0000:0000:0000:0000:ffff:7f00:0001": "127.0.0.1",
		"example.com":                             "example.com",
		"example.com:443":                         "example.com:443",
		"::1":                                     "::1",
		"[::1]:8080":                              "[::1]:8080",
	}

	for input, expected := range cases {
		require.Equal(t, expected, CanonicalizeHost(input), "input: %s", input)
	}
}

func TestSetupHeadlessNetworkPolicy_Nil(t *testing.T) {
	require.NoError(t, SetupHeadlessNetworkPolicy(nil, nil))
	require.NoError(t, SetupHeadlessNetworkPolicy(&types.Options{}, nil))
}

func startPolicyTestDNS(t *testing.T, records map[string][]string) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var queries atomic.Int32
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			queries.Add(1)
			m := new(dns.Msg).SetReply(q)
			for _, question := range q.Question {
				for _, ipStr := range records[question.Name] {
					rrType, isV6 := "A", strings.Contains(ipStr, ":")
					if isV6 {
						rrType = "AAAA"
					}
					if (question.Qtype == dns.TypeA && !isV6) || (question.Qtype == dns.TypeAAAA && isV6) {
						if rr, err := dns.NewRR(question.Name + " 60 IN " + rrType + " " + ipStr); err == nil {
							m.Answer = append(m.Answer, rr)
						}
					}
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()); require.NoError(t, <-done) })
	return pc.LocalAddr().String(), &queries
}

func registerStubDialers(t *testing.T, execID, resolverAddr string, npOpts networkpolicy.Options, excludeTargets []string) {
	t.Helper()
	fd, err := fastdialer.NewDialer(fastdialer.Options{BaseResolvers: []string{resolverAddr}, MaxRetries: 1, CacheType: fastdialer.Memory})
	require.NoError(t, err)
	np, err := networkpolicy.New(npOpts)
	require.NoError(t, err)
	require.NoError(t, dialers.Set(execID, &Dialers{Fastdialer: fd, NetworkPolicy: np, ExcludeTargets: excludeTargets}))
	t.Cleanup(func() { dialers.Delete(execID); fd.Close() })
}

func useTestDefaultResolver(t *testing.T, resolverAddr string) {
	t.Helper()
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", resolverAddr)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = prev })
}

func TestIsHostAllowedHostnameAndResolutionPolicy(t *testing.T) {
	pub := []string{"93.184.216.34"}
	dnsAddr, queries := startPolicyTestDNS(t, map[string][]string{
		"excluded.test.": pub, "sub.excluded.test.": pub, "a.b.excluded.test.": pub,
		"regex.test.": pub, "xn--bcher-kva.example.": pub, "sub.xn--bcher-kva.example.": pub,
		"xn--mnchen-3ya.example.": pub, "sub.xn--mnchen-3ya.example.": pub,
		"allowed.test.": pub, "notexcluded.test.": pub, "excluded.test.other.com.": pub, "sub.regex.test.": pub,
		"public-only.test.": pub, "dual-v4.test.": {"93.184.216.34", "127.0.0.1"},
		"dual-v4-v6.test.": {"93.184.216.34", "::1"}, "mapped-v6.test.": {"::ffff:127.0.0.1"},
		"private-only.test.": {"10.0.0.1"}, "allow-only.test.": {"203.0.113.10"},
		"allow-mixed.test.": {"203.0.113.10", "198.51.100.1"}, "other-only.test.": {"198.51.100.1"},
	})
	useTestDefaultResolver(t, dnsAddr)

	t.Run("hostname exclusion rules", func(t *testing.T) {
		excludes := []string{"excluded.test", `^regex\.test$`, "bücher.example", "xn--mnchen-3ya.example"}
		var denyList []string
		for _, ex := range excludes {
			denyList = append(denyList, excludeHostRules(ex)...)
		}
		execID := t.Name()
		registerStubDialers(t, execID, dnsAddr, networkpolicy.Options{DenyList: denyList}, excludes)
		for _, target := range []string{
			"excluded.test", "EXCLUDED.TEST", "excluded.test.", "sub.excluded.test", "a.b.excluded.test.",
			"http://sub.excluded.test:8080/path", "https://excluded.test./path", "ws://sub.excluded.test:9999",
			"regex.test", "regex.test.", "REGEX.TEST", "bücher.example", "xn--bcher-kva.example",
			"sub.xn--bcher-kva.example.", "BÜCHER.EXAMPLE.", "http://bücher.example:8080/path",
			"münchen.example", "sub.münchen.example.", "xn--mnchen-3ya.example",
		} {
			before := queries.Load()
			require.False(t, IsHostAllowed(execID, target), target)
			require.Equal(t, before, queries.Load(), "must deny %s before DNS", target)
		}
		for _, target := range []string{"allowed.test", "allowed.test.", "notexcluded.test", "excluded.test.other.com", "sub.regex.test"} {
			require.True(t, IsHostAllowed(execID, target), target)
		}
	})
	denyLNA := append(append([]string{"::/128"}, networkpolicy.DefaultIPv4DenylistRanges...), networkpolicy.DefaultIPv6DenylistRanges...)
	denyLNA = append(denyLNA, mappedDenyRanges(denyLNA)...)
	lnaID := t.Name() + "/lna"
	registerStubDialers(t, lnaID, dnsAddr, networkpolicy.Options{DenyList: denyLNA}, nil)
	t.Run("custom resolver and all-IP checks", func(t *testing.T) {
		require.True(t, IsHostAllowed(lnaID, "public-only.test"))
		for _, target := range []string{"dual-v4.test", "dual-v4-v6.test", "mapped-v6.test", "private-only.test", "nxdomain.test", "", "."} {
			require.False(t, IsHostAllowed(lnaID, target), target)
		}
		for _, legacy := range []string{"localhost", "localhost.", "127.1", "2130706433"} {
			before := queries.Load()
			require.False(t, IsHostAllowed(lnaID, legacy), legacy)
			require.False(t, IsHostnameAllowed(lnaID, legacy), legacy)
			require.Equal(t, before, queries.Load(), legacy)
		}
	})
	t.Run("pinning contract and localhost consistency", func(t *testing.T) {
		require.True(t, IsHostnameAllowed(lnaID, "dual-v4.test"))
		require.False(t, IsHostAllowed(lnaID, "dual-v4.test"))
		openID := t.Name() + "/open"
		registerStubDialers(t, openID, dnsAddr, networkpolicy.Options{}, nil)
		before := queries.Load()
		require.True(t, IsHostnameAllowed(openID, "localhost"))
		require.True(t, IsHostAllowed(openID, "localhost"))
		require.Equal(t, before, queries.Load())
		partID := t.Name() + "/deny-v6"
		registerStubDialers(t, partID, dnsAddr, networkpolicy.Options{DenyList: []string{"::1"}}, nil)
		require.True(t, IsHostnameAllowed(partID, "localhost"))
		require.False(t, IsHostAllowed(partID, "localhost"))
	})
	t.Run("CIDR ExcludeTargets and regex IP rules", func(t *testing.T) {
		cidrID := t.Name() + "/cidr"
		registerStubDialers(t, cidrID, dnsAddr, networkpolicy.Options{DenyList: []string{`^192\.0\.2\.\d+$`}}, []string{"198.51.100.0/24", "2001:db8::/32"})
		for _, denied := range []string{"198.51.100.7", "[::ffff:198.51.100.7]", "2001:db8::1", "other-only.test", "192.0.2.10", "[::ffff:192.0.2.10]"} {
			require.False(t, IsHostAllowed(cidrID, denied), denied)
		}
		require.True(t, IsHostAllowed(cidrID, "93.184.216.34"))
	})
	t.Run("allowlist IP CIDR, regex IP, and IDNA forms", func(t *testing.T) {
		setAllow := func(rules ...string) {
			np, err := networkpolicy.New(networkpolicy.Options{AllowList: rules})
			require.NoError(t, err)
			d := GetDialersWithId(lnaID)
			d.Lock()
			d.NetworkPolicy = np
			d.Unlock()
		}
		setAllow("203.0.113.10")
		require.True(t, IsHostAllowed(lnaID, "allow-only.test"))
		require.False(t, IsHostAllowed(lnaID, "allow-mixed.test"))
		require.False(t, IsHostAllowed(lnaID, "other-only.test"))
		setAllow(`^203\.0\.113\.\d+$`)
		require.True(t, IsHostAllowed(lnaID, "203.0.113.7"))
		require.False(t, IsHostAllowed(lnaID, "198.51.100.1"))
		setAllow(`^xn--bcher-kva\.example$`)
		require.True(t, IsHostAllowed(lnaID, "bücher.example"))
		require.True(t, IsHostAllowed(lnaID, "BÜCHER.EXAMPLE."))
		require.False(t, IsHostAllowed(lnaID, "public-only.test"))
	})
	t.Run("fallback lookup when fastdialer nil", func(t *testing.T) {
		np, err := networkpolicy.New(networkpolicy.Options{DenyList: append(excludeHostRules("public-only.test"), "127.0.0.0/8")})
		require.NoError(t, err)
		fallbackID := t.Name() + "/nil-fd"
		require.NoError(t, dialers.Set(fallbackID, &Dialers{NetworkPolicy: np}))
		t.Cleanup(func() { dialers.Delete(fallbackID) })
		require.True(t, IsHostAllowed(fallbackID, "allow-only.test"))
		require.False(t, IsHostAllowed(fallbackID, "dual-v4.test"))
		require.False(t, IsHostAllowed(fallbackID, "sub.public-only.test"))
	})
}
