package oracle

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeVSNNUMBoundaries(t *testing.T) {
	require.Equal(t, "", decodeVSNNUM(0))
	require.Equal(t, "0.0.0.0.1", decodeVSNNUM(1))
	require.Equal(t, "255.15.255.15.255", decodeVSNNUM(0xFFFFFFFF))
}

func TestBuildTNSConnectValidationAndFraming(t *testing.T) {
	pkt, err := buildTNSConnect("127.0.0.1", "1521")
	require.NoError(t, err)
	require.Equal(t, len(pkt), int(binary.BigEndian.Uint16(pkt[0:2])))
	require.Equal(t, byte(tnsPacketConnect), pkt[4])
	require.Equal(t, uint16(tnsConnectHeaderLen), binary.BigEndian.Uint16(pkt[26:28]))
	require.Equal(t, uint16(len(pkt)-tnsConnectHeaderLen), binary.BigEndian.Uint16(pkt[24:26]))

	_, err = buildTNSConnect("127.0.0.1)(HOST=evil", "1521")
	require.Error(t, err)
	_, err = buildTNSConnect("127.0.0.1", "1521)")
	require.Error(t, err)
}
