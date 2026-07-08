package icmpv4

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestEchoRequestRoundTrip(t *testing.T) {
	msg := NewEchoRequest(0x1234, 0x5678, []byte("payload"))
	packet := msg.Marshal()

	if Checksum(packet) != 0 {
		t.Fatalf("checksum = %#x, want 0", Checksum(packet))
	}

	parsed, err := Unmarshal(packet)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	id, seq, ok := parsed.EchoIDSeq()
	if !ok || id != 0x1234 || seq != 0x5678 {
		t.Fatalf("EchoIDSeq = %#x %#x %v, want %#x %#x true", id, seq, ok, 0x1234, 0x5678)
	}
}

func TestInnerIPv4(t *testing.T) {
	innerPayload := make([]byte, 8)
	binary.BigEndian.PutUint16(innerPayload[0:2], 12345)
	binary.BigEndian.PutUint16(innerPayload[2:4], 33434)

	innerIP := make([]byte, 20+len(innerPayload))
	innerIP[0] = 0x45
	innerIP[9] = ProtocolUDP
	copy(innerIP[12:16], net.IPv4(192, 0, 2, 10).To4())
	copy(innerIP[16:20], net.IPv4(198, 51, 100, 20).To4())
	copy(innerIP[20:], innerPayload)

	msg := Message{
		Type: TypeTimeExceeded,
		Code: 0,
		Data: innerIP,
	}

	inner, ok := msg.InnerIPv4()
	if !ok {
		t.Fatal("InnerIPv4 returned !ok")
	}
	if !inner.Src.Equal(net.IPv4(192, 0, 2, 10)) || !inner.Dst.Equal(net.IPv4(198, 51, 100, 20)) {
		t.Fatalf("inner src/dst = %s/%s", inner.Src, inner.Dst)
	}
	if inner.Protocol != ProtocolUDP {
		t.Fatalf("protocol = %d, want %d", inner.Protocol, ProtocolUDP)
	}
	if binary.BigEndian.Uint16(inner.Payload[2:4]) != 33434 {
		t.Fatalf("dst port = %d, want 33434", binary.BigEndian.Uint16(inner.Payload[2:4]))
	}
}
