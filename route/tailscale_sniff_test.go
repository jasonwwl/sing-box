package route

import (
	"encoding/hex"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"

	"github.com/stretchr/testify/require"
)

func TestTailscalePacketSniffers(t *testing.T) {
	t.Parallel()
	var action option.RuleAction
	action.Action = C.RuleActionTypeSniff
	action.SniffOptions.Sniffer = []string{C.ProtocolSTUN, C.ProtocolTailscaleDisco}
	built, err := R.NewRuleAction(nil, action)
	require.NoError(t, err)
	explicit := built.(*R.RuleActionSniff).PacketSniffers
	request, err := hex.DecodeString("000100142112a442000102030405060708090a0b802200087461696c6e6f6465802800048aabad90")
	require.NoError(t, err)
	disco := make([]byte, 128)
	copy(disco, "TS💬")
	client := R.NewClientItem([]string{C.ClientTailscale})
	for _, sniffers := range [][]sniff.PacketSniffer{defaultPacketSniffers, explicit} {
		for _, test := range []struct {
			data      []byte
			protocol  string
			tailscale bool
		}{
			{disco, C.ProtocolTailscaleDisco, true},
			{request, C.ProtocolSTUN, true},
			{[]byte("\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl"), C.ProtocolSTUN, false},
		} {
			var metadata adapter.InboundContext
			require.NoError(t, sniff.PeekPacket(t.Context(), &metadata, test.data, sniffers...))
			require.Equal(t, test.protocol, metadata.Protocol)
			require.Equal(t, test.tailscale, client.Match(&metadata))
		}
	}
}
