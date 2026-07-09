package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	OpcodeQuery  = 0
	OpcodeIQuery = 1
	OpcodeStatus = 2

	NOERROR  = 0
	FORMERR  = 1
	SERVfAIL = 2
	NXDOMAIN = 3

	A     = 1
	NS    = 2
	CNAME = 5
	SOA   = 6
	WKS   = 11
	PTR   = 12
	HINFO = 13
	MX    = 15
	AAAA  = 28
	AXFR  = 252
	ANY   = 255
)

const (
	NameMaxRecurionDepth = 8
)

type Message struct {
	ID          uint16
	QR          bool
	Opcode      uint8
	AA          bool
	TC          bool
	RD          bool
	RA          bool
	Z           uint8
	RCode       uint8
	questions   []Question
	answers     []RR
	authorities []RR
	additionals []RR
}

type Question struct {
	name  string
	typ   uint16
	class uint16
}

type RR struct {
	name  string
	typ   uint16
	class uint16
	ttl   uint32
	data  []byte
}

func parseName(data []byte, offset, dep int) (int, string, error) {
	if dep >= NameMaxRecurionDepth {
		return 0, "", fmt.Errorf("name recursion too deep, max = %d", NameMaxRecurionDepth)
	}

	name := ""
	now := offset
	for {
		if now < 0 || now >= len(data) {
			return 0, "", errors.New("name data too short")
		}
		if (data[now] & 0xC0) == 0xC0 { // pointer
			if now+2 > len(data) {
				return 0, "", errors.New("name data too short")
			}

			ptrOffset := binary.BigEndian.Uint16(data[now:now+2]) & 0x3fff
			_, ptrName, err := parseName(data, int(ptrOffset), dep+1)
			if err != nil {
				return 0, "", err
			}

			return now + 2 - offset, name + ptrName, nil
		} else if (data[now] & 0xC0) != 0 {
			return 0, "", errors.New("invalid name label")
		} else if data[now] == 0x00 { // name ends
			now += 1
			break
		} else {
			length := int(data[now])
			if now+1+length > len(data) {
				return 0, "", errors.New("name data too short")
			}

			name += string(data[now+1:now+1+length]) + "."
			now += length + 1
		}
	}

	return now - offset, name, nil

}
func parseQuestion(data []byte, offset int) (int, Question, error) {
	n, name, err := parseName(data, offset, 0)
	if err != nil {
		return 0, Question{}, err
	}
	if offset+n+4 > len(data) {
		return 0, Question{}, errors.New("question data too short")
	}
	typ := binary.BigEndian.Uint16(data[offset+n : offset+n+2])
	class := binary.BigEndian.Uint16(data[offset+n+2 : offset+n+4])
	return n + 4, Question{name, typ, class}, nil
}
func parseRR(data []byte, offset int) (int, RR, error) {
	n, name, err := parseName(data, offset, 0)
	if err != nil {
		return 0, RR{}, err
	}
	if offset+n+10 > len(data) {
		return 0, RR{}, errors.New("RR data too short")
	}
	typ := binary.BigEndian.Uint16(data[offset+n : offset+n+2])
	class := binary.BigEndian.Uint16(data[offset+n+2 : offset+n+4])
	ttl := binary.BigEndian.Uint32(data[offset+n+4 : offset+n+8])
	dataLength := binary.BigEndian.Uint16(data[offset+n+8 : offset+n+10])

	if offset+n+10+int(dataLength) > len(data) {
		return 0, RR{}, errors.New("RR data too short")
	}

	copiedData := make([]byte, dataLength)
	copy(copiedData, data[offset+n+10:offset+n+10+int(dataLength)])

	return n + 10 + int(dataLength), RR{name, typ, class, ttl, copiedData}, nil
}

func Unmarshal(data []byte) (Message, error) {
	if len(data) < 12 {
		return Message{}, errors.New("DNS message too short")
	}

	flag := binary.BigEndian.Uint16(data[2:4])
	msg := Message{
		ID:          binary.BigEndian.Uint16(data[:2]),
		QR:          (flag >> 15) == 1,
		Opcode:      uint8((flag >> 11) & 0xf),
		AA:          ((flag >> 10) & 1) == 1,
		TC:          ((flag >> 9) & 1) == 1,
		RD:          ((flag >> 8) & 1) == 1,
		RA:          ((flag >> 7) & 1) == 1,
		Z:           uint8((flag >> 4) & 0x7),
		RCode:       uint8(flag & 0xf),
		questions:   make([]Question, binary.BigEndian.Uint16(data[4:6])),
		answers:     make([]RR, binary.BigEndian.Uint16(data[6:8])),
		authorities: make([]RR, binary.BigEndian.Uint16(data[8:10])),
		additionals: make([]RR, binary.BigEndian.Uint16(data[10:12])),
	}

	offset := 12 // size of header

	for i := 0; i < len(msg.questions); i++ {
		n, question, err := parseQuestion(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.questions[i] = question
		offset += n
	}
	for i := 0; i < len(msg.answers); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.answers[i] = RR
		offset += n
	}
	for i := 0; i < len(msg.authorities); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.authorities[i] = RR
		offset += n
	}
	for i := 0; i < len(msg.additionals); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.additionals[i] = RR
		offset += n
	}

	return msg, nil
}
