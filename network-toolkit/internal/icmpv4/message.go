package icmpv4

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	TypeEchoReply              byte = 0
	TypeDestinationUnreachable byte = 3
	TypeEchoRequest            byte = 8
	TypeTimeExceeded           byte = 11
	TypeParameterProblem       byte = 12

	ProtocolICMP byte = 1
	ProtocolUDP  byte = 17
)

type Message struct {
	Type byte
	Code byte
	Rest [4]byte
	Data []byte
}

func Checksum(data []byte) uint16 {
	var sum uint32

	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}

	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}

func NewEchoRequest(identifier, seq uint16, payload []byte) Message {
	var rest [4]byte
	binary.BigEndian.PutUint16(rest[0:2], identifier)
	binary.BigEndian.PutUint16(rest[2:4], seq)

	return Message{
		Type: TypeEchoRequest,
		Code: 0,
		Rest: rest,
		Data: payload,
	}
}

func (m Message) Marshal() []byte {
	packet := make([]byte, 8+len(m.Data))
	packet[0] = m.Type
	packet[1] = m.Code
	copy(packet[4:8], m.Rest[:])
	copy(packet[8:], m.Data)
	binary.BigEndian.PutUint16(packet[2:4], Checksum(packet))
	return packet
}

func Unmarshal(packet []byte) (Message, error) {
	if len(packet) < 8 {
		return Message{}, errors.New("icmp packet too short")
	}
	if packet[0] == TypeEchoReply && packet[1] == 0 && Checksum(packet) != 0 {
		return Message{}, errors.New("invalid icmp checksum")
	}

	var rest [4]byte
	copy(rest[:], packet[4:8])

	return Message{
		Type: packet[0],
		Code: packet[1],
		Rest: rest,
		Data: packet[8:],
	}, nil
}

func (m Message) EchoIDSeq() (identifier, seq uint16, ok bool) {
	if !m.IsEcho() {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(m.Rest[0:2]), binary.BigEndian.Uint16(m.Rest[2:4]), true
}

func (m Message) IsEcho() bool {
	return (m.Type == TypeEchoRequest || m.Type == TypeEchoReply) && m.Code == 0
}

func (m Message) IsError() bool {
	return m.Type == TypeDestinationUnreachable ||
		m.Type == TypeTimeExceeded ||
		m.Type == TypeParameterProblem
}

func ErrorMessage(typ, code byte) string {
	switch typ {
	case TypeDestinationUnreachable:
		switch code {
		case 0:
			return "Destination Network Unreachable"
		case 1:
			return "Destination Host Unreachable"
		case 2:
			return "Destination Protocol Unreachable"
		case 3:
			return "Destination Port Unreachable"
		case 4:
			return "Fragmentation Needed"
		default:
			return fmt.Sprintf("Destination Unreachable: code %d", code)
		}
	case TypeTimeExceeded:
		switch code {
		case 0:
			return "Time to live exceeded"
		case 1:
			return "Fragment reassembly time exceeded"
		default:
			return fmt.Sprintf("Time Exceeded: code %d", code)
		}
	case TypeParameterProblem:
		switch code {
		case 0:
			return "Parameter problem"
		case 1:
			return "Missing required option"
		default:
			return fmt.Sprintf("Parameter Problem: code %d", code)
		}
	default:
		return fmt.Sprintf("ICMP type %d code %d", typ, code)
	}
}
