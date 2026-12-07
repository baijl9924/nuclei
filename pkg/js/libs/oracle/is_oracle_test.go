package oracle_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/oracle"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

var oracleVersionExtractorRe = regexp.MustCompile(`Oracle TNS Listener Version:([0-9.]+)`)

func buildTNSRefusePacket(refuseData string) []byte {
	payload := []byte(refuseData)
	pktLen := 12 + len(payload)
	pkt := make([]byte, pktLen)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(pktLen))
	pkt[4] = 4 // TNS Refuse
	pkt[8] = 0x22
	binary.BigEndian.PutUint16(pkt[10:12], uint16(len(payload)))
	copy(pkt[12:], payload)
	return pkt
}

func startMockTCPServer(t *testing.T, network, addr string, handle func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handle(c)
			}(conn)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func readClientProbe(c net.Conn) ([]byte, error) {
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return buf[:n], nil
}

func executeOracleJS(t *testing.T, execID, script, host string, port int) (compiler.ExecuteResult, error) {
	t.Helper()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	args := compiler.NewExecuteArgs()
	args.Args["Host"] = host
	args.Args["Port"] = strconv.Itoa(port)

	return compiler.New().ExecuteWithOptions(t.Context(), program, args, &compiler.ExecuteOptions{
		ExecutionId: execID,
		Source:      &script,
		TimeoutVariants: &types.Timeouts{
			JsCompilerExecutionTimeout: 5 * time.Second,
		},
	})
}

func TestIsOracleJSModuleFunction(t *testing.T) {
	// Matches production templates javascript/detection/oracle-detect.yaml
	// and javascript/detection/oracle-tns-listener.yaml.
	const script = `
		let m = require('nuclei/oracle');
		let response = m.IsOracle(Host, Port);
		Export(response);
	`

	tests := []struct {
		name          string
		refuseData    string
		wantVersion   string
		wantVSNNUM    string
		wantErrCode   string
		wantNoVersion bool
	}{
		{
			name:        "Oracle 12.1.0.2.0",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=202375680)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))",
			wantVersion: "12.1.0.2.0",
			wantVSNNUM:  "202375680",
			wantErrCode: "1189",
		},
		{
			name:        "Oracle 18c",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=301989888)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
			wantVersion: "18.0.0.0.0",
			wantVSNNUM:  "301989888",
			wantErrCode: "12514",
		},
		{
			name:        "Oracle 19c",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
			wantVersion: "19.0.0.0.0",
			wantVSNNUM:  "318767104",
			wantErrCode: "12514",
		},
		{
			name:        "Oracle 21c",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=352321536)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
			wantVersion: "21.0.0.0.0",
			wantVSNNUM:  "352321536",
			wantErrCode: "12514",
		},
		{
			name:          "Oracle 23ai VSNNUM zero",
			refuseData:    "(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
			wantVSNNUM:    "0",
			wantErrCode:   "12514",
			wantNoVersion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reply := buildTNSRefusePacket(tc.refuseData)
			host, port := startMockTCPServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
				req, err := readClientProbe(c)
				if err != nil || len(req) < 8 || req[4] != 1 {
					return
				}
				_, _ = c.Write(reply)
			})

			res, err := executeOracleJS(t, "exec-mod-"+t.Name(), script, host, port)
			require.NoError(t, err)
			require.True(t, res.GetSuccess())

			respStr, ok := res["response"].(string)
			require.True(t, ok, "expected JSON string response, got %T", res["response"])
			require.Contains(t, respStr, `"IsOracle": true`)
			if tc.wantErrCode != "" {
				require.Contains(t, respStr, "ERROR_CODE:"+tc.wantErrCode)
			}
			if tc.wantVSNNUM != "" {
				require.Contains(t, respStr, "VSNNUM:"+tc.wantVSNNUM)
			}
			if tc.wantNoVersion {
				require.NotContains(t, respStr, "Oracle TNS Listener Version:")
			} else {
				m := oracleVersionExtractorRe.FindStringSubmatch(respStr)
				require.Len(t, m, 2, "expected version extractor regex match in %q", respStr)
				require.Equal(t, tc.wantVersion, m[1])
			}
		})
	}
}

func TestIsOracleClientMethodCompatibility(t *testing.T) {
	const script = `
		let m = require('nuclei/oracle');
		let client = new m.OracleClient();
		let response = client.IsOracle(Host, Port);
		Export(response);
	`

	cases := []struct {
		name        string
		refuseData  string
		wantVersion string
	}{
		{
			name:        "Oracle 12.1.0.2.0",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=202375680)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))",
			wantVersion: "12.1.0.2.0",
		},
		{
			name:        "Oracle 19c",
			refuseData:  "(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
			wantVersion: "19.0.0.0.0",
		},
		{
			name:       "Oracle 23ai VSNNUM zero",
			refuseData: "(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := buildTNSRefusePacket(tc.refuseData)
			host, port := startMockTCPServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
				if _, err := readClientProbe(c); err != nil {
					return
				}
				_, _ = c.Write(reply)
			})

			res, err := executeOracleJS(t, "exec-client-"+t.Name(), script, host, port)
			require.NoError(t, err)
			require.True(t, res.GetSuccess())

			respStr, ok := res["response"].(string)
			require.True(t, ok)
			require.Contains(t, respStr, `"IsOracle": true`)
			if tc.wantVersion != "" {
				m := oracleVersionExtractorRe.FindStringSubmatch(respStr)
				require.Len(t, m, 2)
				require.Equal(t, tc.wantVersion, m[1])
			} else {
				require.NotContains(t, respStr, "Oracle TNS Listener Version:")
			}
		})
	}
}

func TestIsOracleEdgeAndMalformedResponses(t *testing.T) {
	tests := []struct {
		name         string
		handle       func(net.Conn)
		wantIsOracle bool
		wantContains []string
		wantExcludes []string
	}{
		{
			name: "refuse missing ERR field does not panic",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				_, _ = c.Write(buildTNSRefusePacket("(DESCRIPTION=(TMP=)(VSNNUM=318767104))"))
			},
			wantIsOracle: true,
			wantContains: []string{"Oracle TNS Listener Version:19.0.0.0.0", "VSNNUM:318767104"},
			wantExcludes: []string{"ERROR_CODE:"},
		},
		{
			name: "overflow VSNNUM does not panic",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				_, _ = c.Write(buildTNSRefusePacket("(DESCRIPTION=(TMP=)(VSNNUM=99999999999999999999)(ERR=12514))"))
			},
			wantIsOracle: true,
			wantContains: []string{"ERROR_CODE:12514"},
			wantExcludes: []string{"Oracle TNS Listener Version:"},
		},
		{
			name: "hardened listener omitting VSNNUM",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				_, _ = c.Write(buildTNSRefusePacket("(DESCRIPTION=(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))"))
			},
			wantIsOracle: true,
			wantContains: []string{"ERROR_CODE:12514"},
			wantExcludes: []string{"Oracle TNS Listener Version:"},
		},
		{
			name: "fragmented TNS refuse packet reassembled",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				pkt := buildTNSRefusePacket("(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))")
				_, _ = c.Write(pkt[:8])
				time.Sleep(15 * time.Millisecond)
				_, _ = c.Write(pkt[8:])
			},
			wantIsOracle: true,
			wantContains: []string{"Oracle TNS Listener Version:19.0.0.0.0", "ERROR_CODE:12514"},
		},
		{
			name: "empty EOF response",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
			},
			wantIsOracle: false,
		},
		{
			name: "short non-Oracle reply",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				_, _ = c.Write([]byte("OK\r\n"))
			},
			wantIsOracle: false,
		},
		{
			name: "HTTP reply",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			},
			wantIsOracle: false,
		},
		{
			name: "echo server reflecting Connect packet",
			handle: func(c net.Conn) {
				req, err := readClientProbe(c)
				if err == nil && len(req) > 0 {
					_, _ = c.Write(req)
				}
			},
			wantIsOracle: false,
		},
		{
			name: "binary TNS accept without Oracle descriptor markers is rejected",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				pkt := make([]byte, 32)
				binary.BigEndian.PutUint16(pkt[0:2], 32)
				pkt[4] = 2 // TNS Accept without any Oracle descriptor markers
				_, _ = c.Write(pkt)
			},
			wantIsOracle: false,
		},
		{
			name: "malformed header with declared length shorter than TNS header",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				pkt := buildTNSRefusePacket("(DESCRIPTION=(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514))))")
				binary.BigEndian.PutUint16(pkt[0:2], 4) // < 8-byte header
				_, _ = c.Write(pkt)
			},
			wantIsOracle: false,
		},
		{
			name: "truncated TNS refuse frame shorter than declared length",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				pkt := buildTNSRefusePacket("(DESCRIPTION=(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514))))")
				binary.BigEndian.PutUint16(pkt[0:2], uint16(len(pkt)+40)) // declares more bytes than sent
				_, _ = c.Write(pkt)
			},
			wantIsOracle: false,
		},
		{
			name: "malformed header with declared length exceeding response cap",
			handle: func(c net.Conn) {
				_, _ = readClientProbe(c)
				pkt := buildTNSRefusePacket("(DESCRIPTION=(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514))))")
				binary.BigEndian.PutUint16(pkt[0:2], 65535) // > 4096-byte cap
				_, _ = c.Write(pkt)
			},
			wantIsOracle: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			execID := "exec-edge-" + t.Name()
			require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
			t.Cleanup(func() { protocolstate.Close(execID) })

			host, port := startMockTCPServer(t, "tcp", "127.0.0.1:0", tc.handle)
			ctx := context.WithValue(t.Context(), "executionId", execID) //nolint:staticcheck

			resp, err := (&oracle.OracleClient{}).IsOracle(ctx, host, port)
			require.NoError(t, err)
			require.Equal(t, tc.wantIsOracle, resp.IsOracle)
			for _, sub := range tc.wantContains {
				require.Contains(t, resp.Banner, sub)
			}
			for _, sub := range tc.wantExcludes {
				require.NotContains(t, resp.Banner, sub)
			}
		})
	}
}

func TestIsOracleRespectsContextCancellation(t *testing.T) {
	execID := "exec-cancel-" + t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	host, port := startMockTCPServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
		_, _ = readClientProbe(c)
		<-release
	})

	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	ctx = context.WithValue(ctx, "executionId", execID) //nolint:staticcheck

	start := time.Now()
	_, err := (&oracle.OracleClient{}).IsOracle(ctx, host, port)
	elapsed := time.Since(start)

	require.Error(t, err)
	require.Less(t, elapsed, 2*time.Second, "IsOracle ignored context cancellation and hung")
}

func TestIsOracleIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = ln.Close()

	execID := "exec-ipv6-" + t.Name()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	reply := buildTNSRefusePacket("(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))")
	host, port := startMockTCPServer(t, "tcp6", "[::1]:0", func(c net.Conn) {
		if _, err := readClientProbe(c); err != nil {
			return
		}
		_, _ = c.Write(reply)
	})

	ctx := context.WithValue(t.Context(), "executionId", execID) //nolint:staticcheck
	resp, err := oracle.IsOracle(ctx, host, port)
	require.NoError(t, err)
	require.True(t, resp.IsOracle)
	require.Contains(t, resp.Banner, "Oracle TNS Listener Version:19.0.0.0.0")
}

func TestIsOracleVSNNUMBitLayout(t *testing.T) {
	tests := []struct {
		name        string
		vsnnum      string
		wantVersion string
	}{
		{name: "Oracle 8.1.7.4.0", vsnnum: "135296000", wantVersion: "8.1.7.4.0"},
		{name: "Oracle 11.2.0.4.0", vsnnum: "186647552", wantVersion: "11.2.0.4.0"},
		{name: "Oracle 12.1.0.2.0", vsnnum: "202375680", wantVersion: "12.1.0.2.0"},
		{name: "Oracle 18.0.0.0.0", vsnnum: "301989888", wantVersion: "18.0.0.0.0"},
		{name: "Oracle 19.0.0.0.0", vsnnum: "318767104", wantVersion: "19.0.0.0.0"},
		{name: "Oracle 21.0.0.0.0", vsnnum: "352321536", wantVersion: "21.0.0.0.0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			execID := "exec-vsn-" + t.Name()
			require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
			t.Cleanup(func() { protocolstate.Close(execID) })

			reply := buildTNSRefusePacket("(DESCRIPTION=(TMP=)(VSNNUM=" + tc.vsnnum + ")(ERR=12514))")
			host, port := startMockTCPServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
				if _, err := readClientProbe(c); err != nil {
					return
				}
				_, _ = c.Write(reply)
			})

			ctx := context.WithValue(t.Context(), "executionId", execID) //nolint:staticcheck
			resp, err := oracle.IsOracle(ctx, host, port)
			require.NoError(t, err)
			require.True(t, resp.IsOracle)
			require.Contains(t, resp.Banner, "Oracle TNS Listener Version:"+tc.wantVersion)
			require.Contains(t, resp.Banner, "VSNNUM:"+tc.vsnnum)
		})
	}
}
