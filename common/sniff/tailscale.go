package sniff

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// TailscaleDisco recognizes the outer envelope, without authenticating the payload.
// https://github.com/tailscale/tailscale/blob/v1.104.7/disco/disco.go
func TailscaleDisco(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	const magic = "TS\xf0\x9f\x92\xac"
	// Magic, public key, nonce, box overhead and at least a type and version.
	const minSize = len(magic) + 32 + 24 + 16 + 2
	if len(packet) < minSize || string(packet[:len(magic)]) != magic {
		return os.ErrInvalid
	}
	metadata.Protocol = C.ProtocolTailscaleDisco
	metadata.Client = C.ClientTailscale
	return nil
}

// Match only the Binding request layout produced by Tailscale's stun.Request.
// Other STUN messages keep their normal classification.
// https://github.com/tailscale/tailscale/blob/v1.104.7/net/stun/stun.go
func isTailscaleSTUNRequest(packet []byte) bool {
	const (
		header      = "\x00\x01\x00\x14\x21\x12\xa4\x42"
		software    = "\x80\x22\x00\x08tailnode"
		fingerprint = "\x80\x28\x00\x04"
	)
	return len(packet) == 40 &&
		string(packet[:8]) == header &&
		string(packet[20:32]) == software &&
		string(packet[32:36]) == fingerprint &&
		binary.BigEndian.Uint32(packet[36:]) == crc32.ChecksumIEEE(packet[:32])^0x5354554e
}
