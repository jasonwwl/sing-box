package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"

	"github.com/stretchr/testify/require"
)

func TestWireGuardPacketSniffers(t *testing.T) {
	t.Parallel()
	packet := make([]byte, 148)
	packet[0], packet[4], packet[8], packet[116] = 1, 7, 9, 11
	for _, names := range [][]string{
		nil, {C.ProtocolWireGuard},
		{C.ProtocolBitTorrent, C.ProtocolWireGuard},
		{C.ProtocolWireGuard, C.ProtocolBitTorrent},
	} {
		sniffers := defaultPacketSniffers
		if names != nil {
			var action option.RuleAction
			action.Action = C.RuleActionTypeSniff
			action.SniffOptions.Sniffer = names
			built, err := R.NewRuleAction(nil, action)
			require.NoError(t, err)
			sniffers = built.(*R.RuleActionSniff).PacketSniffers
		}
		var metadata adapter.InboundContext
		require.NoError(t, sniff.PeekPacket(t.Context(), &metadata, packet, sniffers...))
		require.Equal(t, C.ProtocolWireGuard, metadata.Protocol)
		require.Empty(t, metadata.Client)
	}
	// A normal uTP data packet of the same length has a distinct connection ID.
	packet[2] = 0x42
	var metadata adapter.InboundContext
	require.NoError(t, sniff.PeekPacket(t.Context(), &metadata, packet, defaultPacketSniffers...))
	require.Equal(t, C.ProtocolBitTorrent, metadata.Protocol)
}
