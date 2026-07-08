package icmpv4

import "net"

type InnerIPv4 struct {
	Src      net.IP
	Dst      net.IP
	Protocol byte
	Payload  []byte
}

func (m Message) InnerIPv4() (InnerIPv4, bool) {
	if !m.IsError() || len(m.Data) < 20+8 {
		return InnerIPv4{}, false
	}

	return parseInnerIPv4(m.Data)
}

func parseInnerIPv4(packet []byte) (InnerIPv4, bool) {
	if packet[0]>>4 != 4 {
		return InnerIPv4{}, false
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || len(packet) < headerLen+8 {
		return InnerIPv4{}, false
	}

	return InnerIPv4{
		Src:      append(net.IP(nil), packet[12:16]...),
		Dst:      append(net.IP(nil), packet[16:20]...),
		Protocol: packet[9],
		Payload:  packet[headerLen:],
	}, true
}
