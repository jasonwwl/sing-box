package sniff_test

import (
	"encoding/hex"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

func TestTailscaleDisco(t *testing.T) {
	t.Parallel()
	valid := make([]byte, 80)
	copy(valid, "TS💬")
	var metadata adapter.InboundContext
	require.NoError(t, sniff.TailscaleDisco(t.Context(), &metadata, valid))
	require.Equal(t, C.ProtocolTailscaleDisco, metadata.Protocol)
	require.Equal(t, C.ClientTailscale, metadata.Client)
	for i := range valid {
		require.Error(t, sniff.TailscaleDisco(t.Context(), &adapter.InboundContext{}, valid[:i]))
	}
	for i := range 6 {
		changed := append([]byte(nil), valid...)
		changed[i] ^= 1
		require.Error(t, sniff.TailscaleDisco(t.Context(), &adapter.InboundContext{}, changed))
	}
	for _, packet := range [][]byte{
		append([]byte{1, 0, 0, 0}, make([]byte, 144)...),        // WireGuard initiation
		append([]byte{0xc0, 0, 0, 0, 1}, make([]byte, 1200)...), // QUIC-shaped
		append([]byte{0x16, 0xfe, 0xfd}, make([]byte, 96)...),   // DTLS-shaped
	} {
		var other adapter.InboundContext
		require.Error(t, sniff.TailscaleDisco(t.Context(), &other, packet))
		require.Empty(t, other.Protocol)
		require.Empty(t, other.Client)
	}
}

func TestTailscaleSTUNClient(t *testing.T) {
	t.Parallel()
	// Binding request with transaction ID 00 through 0b and an RFC 5389 fingerprint.
	request, err := hex.DecodeString("000100142112a442000102030405060708090a0b802200087461696c6e6f6465802800048aabad90")
	require.NoError(t, err)
	var metadata adapter.InboundContext
	require.NoError(t, sniff.STUNMessage(t.Context(), &metadata, request))
	require.Equal(t, C.ProtocolSTUN, metadata.Protocol)
	require.Equal(t, C.ClientTailscale, metadata.Client)
	for i := range request {
		require.Error(t, sniff.STUNMessage(t.Context(), &adapter.InboundContext{}, request[:i]))
		changed := append([]byte(nil), request...)
		changed[i] ^= 1
		var other adapter.InboundContext
		_ = sniff.STUNMessage(t.Context(), &other, changed)
		require.Empty(t, other.Client, "mutated byte %d", i)
	}
	for _, ordinary := range [][]byte{
		[]byte("\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl"),
		[]byte("\x00\x01\x00\x0c\x21\x12\xa4\x42abcdefghijkl\x00\x06\x00\x08tailnode"), // USERNAME
		append(request, 0),
	} {
		var other adapter.InboundContext
		require.NoError(t, sniff.STUNMessage(t.Context(), &other, ordinary))
		require.Equal(t, C.ProtocolSTUN, other.Protocol)
		require.Empty(t, other.Client)
	}
}
