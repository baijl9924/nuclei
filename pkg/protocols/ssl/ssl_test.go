package ssl

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func TestSSLProtocol(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-ssl"
	request := &Request{
		ID:      "duration-ssl",
		Address: "{{Hostname}}",
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	err := request.Compile(executerOpts)
	require.Nil(t, err, "could not compile ssl request")
	require.Equal(t, "duration-ssl", request.GetID())

	var gotEvent output.InternalEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), "scanme.sh:443")
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.Nil(t, err, "could not run ssl request")
	require.NotEmpty(t, gotEvent, "could not get event items")
	requireDurationField(t, gotEvent, "duration")
	extractor := &extractors.Extractor{
		Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
		DSL:  []string{"duration"},
	}
	require.NoError(t, extractor.CompileExtractors())
	require.NotEmpty(t, request.Extract(gotEvent, extractor))

	values := executerOpts.GetTemplateCtx(ctxArgs.MetaInput).GetAll()
	require.Equal(t, gotEvent["duration"], values["duration-ssl_duration"])
}

func requireDurationField(t *testing.T, event output.InternalEvent, key string) {
	t.Helper()

	value, ok := event[key].(float64)
	require.Truef(t, ok, "expected %s to be a float64 duration", key)
	// Local mocks can finish within one timer tick (esp. on Windows), so 0s is valid.
	require.GreaterOrEqual(t, value, float64(0))
	require.Less(t, value, float64(60))
}

func startSSLTestDNS(t *testing.T, ip string) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var queries atomic.Int32
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		queries.Add(1)
		m := new(dns.Msg).SetReply(q)
		if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
			if rr, err := dns.NewRR(q.Question[0].Name + " 60 IN A " + ip); err == nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()); require.NoError(t, <-done) })
	return pc.LocalAddr().String(), &queries
}

func TestSSLObeysExcludedHostnameRules(t *testing.T) {
	var handshakes atomic.Int32
	_, port, err := net.SplitHostPort(serveTLS(t, "127.0.0.1:0", "ssl-target", &handshakes))
	require.NoError(t, err)
	dnsAddr, dnsQueries := startSSLTestDNS(t, "127.0.0.1")
	resolverFile := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(resolverFile, nil, 0o600))
	t.Setenv("RESOLVERS_PATH", resolverFile)
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InternalResolversList = []string{dnsAddr}
	options.ExcludeTargets = []string{"excluded.test", `^regex\.test$`, "bücher.example", "127.0.0.2"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-eh-policy"})
	execOpts.IsMultiProtocol = true
	req := &Request{ID: "ssl-eh-policy", Address: "{{Host}}:{{Port}}", ScanMode: "ctls"}
	require.NoError(t, req.Compile(execOpts))
	for _, tc := range []struct{ name, host, customIP string }{
		{"exact", "excluded.test", ""}, {"subdomain", "sub.excluded.test", ""}, {"trailing-dot", "excluded.test.", ""},
		{"regex", "regex.test", ""}, {"punycode", "xn--bcher-kva.example", ""}, {"legacy-short", "127.2", ""},
		{"legacy-int", "2130706434", ""}, {"excluded-with-allowed-ip", "excluded.test", "127.0.0.1"},
		{"allowed-with-denied-ip", "allowed.test", "127.0.0.2"},
	} {
		t.Run("deny/"+tc.name, func(t *testing.T) {
			beforeDNS, beforeTLS := dnsQueries.Load(), handshakes.Load()
			in := contextargs.NewWithInput(context.Background(), net.JoinHostPort(tc.host, port))
			in.MetaInput.CustomIP = tc.customIP
			err := req.ExecuteWithResults(in, nil, nil, func(*output.InternalWrappedEvent) {})
			require.Error(t, err)
			require.Contains(t, err.Error(), "dropped by network policy")
			require.Equal(t, beforeDNS, dnsQueries.Load())
			require.Equal(t, beforeTLS, handshakes.Load())
		})
	}
	t.Run("allow/non-excluded", func(t *testing.T) {
		var event output.InternalEvent
		in := contextargs.NewWithInput(context.Background(), net.JoinHostPort("allowed.test", port))
		require.NoError(t, req.ExecuteWithResults(in, nil, nil, func(e *output.InternalWrappedEvent) { event = e.InternalEvent }))
		require.Equal(t, "ssl-target", event["subject_cn"])
		require.Equal(t, int32(1), handshakes.Load())
	})
}
