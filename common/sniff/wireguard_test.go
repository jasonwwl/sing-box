package sniff_test

import (
	"encoding/binary"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

func wireGuardPacket(messageType uint32, size int) []byte {
	packet := make([]byte, size)
	binary.LittleEndian.PutUint32(packet, messageType)
	for i := 4; i < size; i++ {
		packet[i] = byte(13*i + 7)
	}
	if messageType != 3 {
		clear(packet[size-16:]) // no cookie
	}
	return packet
}

func TestSniffWireGuard(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		typ  uint32
		size int
	}{
		{1, 148}, {2, 92}, {3, 64},
		{1, 1348}, {2, 1196},
		{0x80000001, 1348}, {0x80000002, 1196},
	} {
		packet := wireGuardPacket(tt.typ, tt.size)
		var metadata adapter.InboundContext
		require.NoError(t, sniff.WireGuard(t.Context(), &metadata, packet))
		require.Equal(t, C.ProtocolWireGuard, metadata.Protocol)
		require.Empty(t, metadata.Client)
		require.Error(t, sniff.UTP(t.Context(), &adapter.InboundContext{}, packet))
		require.Error(t, sniff.WireGuard(t.Context(), &adapter.InboundContext{}, packet[:len(packet)-1]))
		require.Error(t, sniff.WireGuard(t.Context(), &adapter.InboundContext{}, append(packet, 0)))
	}
}

func TestRejectUnrelatedWireGuardPackets(t *testing.T) {
	t.Parallel()
	noKey := wireGuardPacket(1, 148)
	clear(noKey[8:40])
	noMAC := wireGuardPacket(2, 92)
	clear(noMAC[60:76])
	noNonce := wireGuardPacket(3, 64)
	clear(noNonce[8:32])
	noCookie := wireGuardPacket(3, 64)
	clear(noCookie[32:])
	for _, packet := range [][]byte{
		nil, {1}, {1, 0}, {1, 0, 0}, {1, 0, 0, 0},
		noKey, noMAC, noNonce, noCookie,
		wireGuardPacket(1, 92), wireGuardPacket(2, 148),
		wireGuardPacket(1, 1196), wireGuardPacket(2, 1348),
		wireGuardPacket(0x101, 148), wireGuardPacket(0x80000001, 148),
		wireGuardPacket(0x80000002, 92), wireGuardPacket(0x80000003, 64),
		wireGuardPacket(4, 32), wireGuardPacket(4, 148), wireGuardPacket(4, 160),
		wireGuardPacket(5, 148), wireGuardPacket(0x82a10001, 148), // uTP
		wireGuardPacket(0x00010001, 64), // STUN-shaped
		wireGuardPacket(0xfdfe16, 92),   // DTLS-shaped
		wireGuardPacket(0xc0, 1348),     // QUIC-shaped
		append([]byte("TS💬"), make([]byte, 142)...),
	} {
		var metadata adapter.InboundContext
		require.Error(t, sniff.WireGuard(t.Context(), &metadata, packet))
		require.Empty(t, metadata.Protocol)
		require.Empty(t, metadata.Client)
	}
}

func FuzzWireGuard(f *testing.F) {
	f.Add(wireGuardPacket(1, 148))
	f.Add(wireGuardPacket(2, 1196))
	f.Add(wireGuardPacket(3, 64))
	f.Add(wireGuardPacket(4, 32))
	f.Fuzz(func(t *testing.T, packet []byte) {
		var metadata adapter.InboundContext
		err := sniff.WireGuard(t.Context(), &metadata, packet)
		if err != nil {
			require.Empty(t, metadata.Protocol)
			return
		}
		require.Equal(t, C.ProtocolWireGuard, metadata.Protocol)
		require.Empty(t, metadata.Client)
		require.Contains(t, []int{64, 92, 148, 1196, 1348}, len(packet))
		require.Contains(t, []byte{1, 2, 3}, packet[0])
	})
}
