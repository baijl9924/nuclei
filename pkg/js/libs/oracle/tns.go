package oracle

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	tnsPacketConnect    = 1
	tnsPacketAccept     = 2
	tnsPacketRefuse     = 4
	tnsPacketResend     = 11
	tnsHeaderSize       = 8
	tnsConnectHeaderLen = 58
	maxTNSResponseBytes = 4096
)

var (
	tnsClassicPrefix = []byte("(DESCRIPTION=(TMP=)(VSNNUM=")
	tnsVSNNUMRe      = regexp.MustCompile(`VSNNUM=(\d+)`)
	tnsErrCodeRe     = regexp.MustCompile(`ERR=(\d+)`)
)

func probeOracleTNS(ctx context.Context, conn net.Conn, host string, port int, timeout time.Duration) (IsOracleResponse, error) {
	if err := ctx.Err(); err != nil {
		return IsOracleResponse{}, err
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return IsOracleResponse{}, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	remoteHost, remotePort := host, strconv.Itoa(port)
	if conn.RemoteAddr() != nil {
		if h, p, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
			remoteHost, remotePort = h, p
		}
	}

	req, err := buildTNSConnect(remoteHost, remotePort)
	if err != nil {
		return IsOracleResponse{}, err
	}
	if _, err := conn.Write(req); err != nil {
		if ctx.Err() != nil {
			return IsOracleResponse{}, ctx.Err()
		}
		return IsOracleResponse{}, err
	}

	response, err := readTNSResponse(ctx, conn)
	if err != nil {
		return IsOracleResponse{}, err
	}
	if !isOracleTNSResponse(response) {
		return IsOracleResponse{}, nil
	}

	return IsOracleResponse{
		IsOracle: true,
		Banner:   parseOracleTNSInfo(response),
	}, nil
}

func buildTNSConnect(host, port string) ([]byte, error) {
	if strings.ContainsAny(host, "()\r\n") || strings.ContainsAny(port, "()\r\n") {
		return nil, fmt.Errorf("invalid oracle TNS host or port")
	}
	connectData := []byte(
		"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=non-abc-existent-ser-vice-123-a-a-bc-asdf)(CID=(PROGRAM=sqlplus)" +
			"(HOST=__jdbc__)(USER=)))(ADDRESS=(PROTOCOL=tcp)(HOST=" + host + ")(PORT=" + port + ")))",
	)
	totalLen := tnsConnectHeaderLen + len(connectData)
	if totalLen > math.MaxUint16 {
		return nil, fmt.Errorf("oracle TNS connect packet too large: %d", totalLen)
	}

	pkt := make([]byte, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(totalLen))
	pkt[4] = tnsPacketConnect
	// Connect header fields matching standard TNS v316/v300 connect probe.
	copy(pkt[8:26], []byte{
		0x01, 0x3c, // Version: 316
		0x01, 0x2c, // Version (Compatible): 300
		0x00, 0x00, // Service Options
		0x80, 0x00, // Session Data Unit Size
		0x7f, 0xff, // Max Transmission Data Unit Size
		0x7f, 0x08, // NT Protocol Characteristics
		0x00, 0x00, // Line Turnaround Value
		0x00, 0x01, // Value of 1 in Hardware
		0x00, 0x00, // Length of Connect Data (filled below)
	})
	binary.BigEndian.PutUint16(pkt[24:26], uint16(len(connectData)))
	binary.BigEndian.PutUint16(pkt[26:28], uint16(tnsConnectHeaderLen))
	binary.BigEndian.PutUint32(pkt[28:32], 0x00000400) // Max Receivable Connect Data
	copy(pkt[tnsConnectHeaderLen:], connectData)
	return pkt, nil
}

func readTNSResponse(ctx context.Context, conn net.Conn) ([]byte, error) {
	var resp []byte
	buf := make([]byte, maxTNSResponseBytes)

	for len(resp) < maxTNSResponseBytes {
		n, err := conn.Read(buf[:maxTNSResponseBytes-len(resp)])
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return resp, nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return resp, nil
			}
			if len(resp) > 0 {
				return resp, nil
			}
			return nil, err
		}
		if n == 0 {
			return resp, nil
		}

		if len(resp) >= 5 && !isTNSPacketType(resp[4]) {
			return resp, nil
		}
		if len(resp) >= 2 {
			declaredLen := int(binary.BigEndian.Uint16(resp[0:2]))
			if declaredLen < tnsHeaderSize || declaredLen > maxTNSResponseBytes {
				return resp, nil
			}
			if len(resp) >= declaredLen {
				return resp[:declaredLen], nil
			}
		}
	}
	return resp, nil
}

func isTNSPacketType(pktType byte) bool {
	return pktType == tnsPacketRefuse || pktType == tnsPacketAccept || pktType == tnsPacketResend
}

// isOracleTNSResponse requires a structurally valid TNS frame length, a valid
// TNS response packet type, and an Oracle TNS descriptor marker so truncated
// frames or unrelated binary protocols are not misclassified as Oracle.
func isOracleTNSResponse(response []byte) bool {
	if len(response) < tnsHeaderSize || !isTNSPacketType(response[4]) {
		return false
	}
	declaredLen := int(binary.BigEndian.Uint16(response[0:2]))
	if declaredLen < tnsHeaderSize || declaredLen > maxTNSResponseBytes || declaredLen != len(response) {
		return false
	}
	payload := response[tnsHeaderSize:]
	if bytes.Contains(payload, tnsClassicPrefix) {
		return true
	}
	return bytes.Contains(payload, []byte("ERROR_STACK=")) || bytes.Contains(payload, []byte("(ERR="))
}

func parseOracleTNSInfo(response []byte) string {
	payload := response
	if len(response) > tnsHeaderSize {
		payload = response[tnsHeaderSize:]
	}

	info := make(map[string]string, 3)
	if m := tnsVSNNUMRe.FindSubmatch(payload); m != nil {
		rawVSN := string(m[1])
		info["VSNNUM"] = rawVSN
		if v, err := strconv.ParseUint(rawVSN, 10, 32); err == nil && v > 0 {
			info["Oracle TNS Listener Version"] = decodeVSNNUM(uint32(v))
		}
	}
	if m := tnsErrCodeRe.FindSubmatch(payload); m != nil {
		info["ERROR_CODE"] = string(m[1])
	}
	return fmt.Sprint(info)
}

// decodeVSNNUM decodes Oracle's 32-bit VSNNUM bitfield (8.4.8.4.8 layout)
// into dotted listener version form. Returns "" for 0.
func decodeVSNNUM(v uint32) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.%d",
		v>>24,
		(v>>20)&0x0F,
		(v>>12)&0xFF,
		(v>>8)&0x0F,
		v&0xFF,
	)
}
