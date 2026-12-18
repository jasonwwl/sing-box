package sniff

import (
	"context"
	"encoding/binary"
	"os"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// Standard WireGuard layouts (https://www.wireguard.com/protocol/) and
// the hybrid handshake layouts in sagernet/wireguard-go/device.
const (
	wireGuardInitiationType       = 1
	wireGuardResponseType         = 2
	wireGuardCookieType           = 3
	wireGuardInitiationSize       = 148
	wireGuardResponseSize         = 92
	wireGuardCookieSize           = 64
	wireGuardHybridInitiationSize = 1348
	wireGuardHybridResponseSize   = 1196
	wireGuardHandshakeRetryMask   = 1 << 31
)

func looksLikeWireGuardInitiation(messageType uint32, size int) bool {
	return size == wireGuardInitiationSize && messageType == wireGuardInitiationType ||
		size == wireGuardHybridInitiationSize && messageType&^wireGuardHandshakeRetryMask == wireGuardInitiationType
}

// WireGuard matches handshake envelopes, without authenticating the peer.
// An isolated transport message (type 4) is too ambiguous to classify.
func WireGuard(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	if len(packet) < 4 {
		return os.ErrInvalid
	}
	messageType := binary.LittleEndian.Uint32(packet)
	var keyOffset int
	switch {
	case looksLikeWireGuardInitiation(messageType, len(packet)):
		keyOffset = 8
	case len(packet) == wireGuardResponseSize && messageType == wireGuardResponseType,
		len(packet) == wireGuardHybridResponseSize && messageType&^wireGuardHandshakeRetryMask == wireGuardResponseType:
		keyOffset = 12
	case len(packet) == wireGuardCookieSize && messageType == wireGuardCookieType:
		// The cookie reply carries a 24-byte nonce and a 32-byte encrypted cookie.
		if [24]byte(packet[8:]) == [24]byte{} || [32]byte(packet[32:]) == [32]byte{} {
			return os.ErrInvalid
		}
	default:
		return os.ErrInvalid
	}
	if keyOffset != 0 {
		// Initiations and responses carry an ephemeral public key and end
		// with MAC1 and MAC2. Only MAC2 is normally all zeroes.
		if [32]byte(packet[keyOffset:]) == [32]byte{} || [16]byte(packet[len(packet)-32:]) == [16]byte{} {
			return os.ErrInvalid
		}
	}
	metadata.Protocol = C.ProtocolWireGuard
	return nil
}
