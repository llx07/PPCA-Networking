package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

type Opcode uint8
type RCode uint8
type Type uint16
type Class uint16

const (
	OpcodeQuery  Opcode = 0
	OpcodeIQuery Opcode = 1
	OpcodeStatus Opcode = 2

	NOERROR  RCode = 0
	FORMERR  RCode = 1
	SERVFAIL RCode = 2
	NXDOMAIN RCode = 3
	NOTIMP   RCode = 4
	REFUSED  RCode = 5

	A     Type = 1
	NS    Type = 2
	CNAME Type = 5
	SOA   Type = 6
	WKS   Type = 11
	PTR   Type = 12
	HINFO Type = 13
	MX    Type = 15
	AAAA  Type = 28
	AXFR  Type = 252
	ANY   Type = 255

	ClassIN Class = 1
)

const (
	nameMaxRecursionDepth = 8
)

type Message struct {
	ID          uint16
	QR          bool
	Opcode      Opcode
	AA          bool
	TC          bool
	RD          bool
	RA          bool
	Z           uint8
	RCode       RCode
	Questions   []Question
	Answers     []RR
	Authorities []RR
	Additionals []RR
}

type Question struct {
	Name  string
	Type  Type
	Class Class
}

type RR struct {
	Name  string
	Type  Type
	Class Class
	TTL   uint32
	RData any
}

type MXData struct {
	Preference uint16
	Exchange   string
}

type SOAData struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}

func NewQuery(id uint16, name string, typ Type) Message {
	return Message{
		ID:     id,
		Opcode: OpcodeQuery,
		Questions: []Question{{
			Name:  name,
			Type:  typ,
			Class: ClassIN,
		}},
	}
}

func parseName(data []byte, offset, dep int) (int, string, error) {
	if dep >= nameMaxRecursionDepth {
		return 0, "", fmt.Errorf("name recursion too deep, max = %d", nameMaxRecursionDepth)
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
		} else if data[now] == 0x00 { // Name ends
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
	typ := Type(binary.BigEndian.Uint16(data[offset+n : offset+n+2]))
	class := Class(binary.BigEndian.Uint16(data[offset+n+2 : offset+n+4]))
	return n + 4, Question{name, typ, class}, nil
}
func parseRData(data []byte, rrStart, rdataStart int, typ Type, raw []byte) (any, error) {
	switch typ {
	case A:
		if len(raw) != 4 {
			return nil, errors.New("A record data length must be 4")
		}
		return net.IP(append([]byte(nil), raw...)), nil
	case AAAA:
		if len(raw) != 16 {
			return nil, errors.New("AAAA record data length must be 16")
		}
		return net.IP(append([]byte(nil), raw...)), nil
	case CNAME, NS, PTR:
		_, name, err := parseName(data, rdataStart, 0)
		if err != nil {
			return nil, err
		}
		return name, nil
	case MX:
		if len(raw) < 3 {
			return nil, errors.New("MX record data too short")
		}
		_, exchange, err := parseName(data, rdataStart+2, 0)
		if err != nil {
			return nil, err
		}
		return MXData{
			Preference: binary.BigEndian.Uint16(raw[0:2]),
			Exchange:   exchange,
		}, nil
	case SOA:
		n, mname, err := parseName(data, rdataStart, 0)
		if err != nil {
			return nil, err
		}
		n2, rname, err := parseName(data, rdataStart+n, 0)
		if err != nil {
			return nil, err
		}
		fieldsStart := rdataStart + n + n2
		if fieldsStart+20 > rrStart+10+len(raw) {
			return nil, errors.New("SOA record data too short")
		}
		return SOAData{
			MName:   mname,
			RName:   rname,
			Serial:  binary.BigEndian.Uint32(data[fieldsStart : fieldsStart+4]),
			Refresh: binary.BigEndian.Uint32(data[fieldsStart+4 : fieldsStart+8]),
			Retry:   binary.BigEndian.Uint32(data[fieldsStart+8 : fieldsStart+12]),
			Expire:  binary.BigEndian.Uint32(data[fieldsStart+12 : fieldsStart+16]),
			Minimum: binary.BigEndian.Uint32(data[fieldsStart+16 : fieldsStart+20]),
		}, nil
	default:
		return append([]byte(nil), raw...), nil
	}
}

func parseRR(data []byte, offset int) (int, RR, error) {
	n, name, err := parseName(data, offset, 0)
	if err != nil {
		return 0, RR{}, err
	}
	if offset+n+10 > len(data) {
		return 0, RR{}, errors.New("RR data too short")
	}
	typ := Type(binary.BigEndian.Uint16(data[offset+n : offset+n+2]))
	class := Class(binary.BigEndian.Uint16(data[offset+n+2 : offset+n+4]))
	ttl := binary.BigEndian.Uint32(data[offset+n+4 : offset+n+8])
	dataLength := binary.BigEndian.Uint16(data[offset+n+8 : offset+n+10])

	if offset+n+10+int(dataLength) > len(data) {
		return 0, RR{}, errors.New("RR data too short")
	}

	rdataStart := offset + n + 10
	raw := data[rdataStart : rdataStart+int(dataLength)]

	rdata, err := parseRData(data, offset+n, rdataStart, typ, raw)
	if err != nil {
		return 0, RR{}, err
	}

	return n + 10 + int(dataLength), RR{name, typ, class, ttl, rdata}, nil
}

func Unmarshal(data []byte) (Message, error) {
	if len(data) < 12 {
		return Message{}, errors.New("DNS message too short")
	}

	flag := binary.BigEndian.Uint16(data[2:4])
	msg := Message{
		ID:          binary.BigEndian.Uint16(data[:2]),
		QR:          (flag >> 15) == 1,
		Opcode:      Opcode((flag >> 11) & 0xf),
		AA:          ((flag >> 10) & 1) == 1,
		TC:          ((flag >> 9) & 1) == 1,
		RD:          ((flag >> 8) & 1) == 1,
		RA:          ((flag >> 7) & 1) == 1,
		Z:           uint8((flag >> 4) & 0x7),
		RCode:       RCode(flag & 0xf),
		Questions:   make([]Question, binary.BigEndian.Uint16(data[4:6])),
		Answers:     make([]RR, binary.BigEndian.Uint16(data[6:8])),
		Authorities: make([]RR, binary.BigEndian.Uint16(data[8:10])),
		Additionals: make([]RR, binary.BigEndian.Uint16(data[10:12])),
	}

	offset := 12 // size of header

	for i := 0; i < len(msg.Questions); i++ {
		n, question, err := parseQuestion(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.Questions[i] = question
		offset += n
	}
	for i := 0; i < len(msg.Answers); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.Answers[i] = RR
		offset += n
	}
	for i := 0; i < len(msg.Authorities); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.Authorities[i] = RR
		offset += n
	}
	for i := 0; i < len(msg.Additionals); i++ {
		n, RR, err := parseRR(data, offset)
		if err != nil {
			return Message{}, err
		}
		msg.Additionals[i] = RR
		offset += n
	}

	return msg, nil
}

type messageEncoder struct {
	nameOffsets map[string]int
}

func newMessageEncoder() *messageEncoder {
	return &messageEncoder{nameOffsets: make(map[string]int)}
}

func splitName(name string) ([]string, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return nil, nil
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("invalid DNS label")
		}
	}
	return labels, nil
}

func suffixKey(labels []string, i int) string {
	return strings.Join(labels[i:], ".") + "."
}

func (e *messageEncoder) appendName(data []byte, name string) ([]byte, error) {
	labels, err := splitName(name)
	if err != nil {
		return nil, err
	}
	if len(labels) == 0 {
		return append(data, 0), nil
	}

	for i, label := range labels {
		suffix := suffixKey(labels, i)
		if offset, ok := e.nameOffsets[suffix]; ok {
			if offset > 0x3fff {
				return nil, errors.New("DNS compression pointer offset too large")
			}
			ptr := 0xc000 | uint16(offset)
			data = binary.BigEndian.AppendUint16(data, ptr)
			return data, nil
		}
		if len(data) <= 0x3fff {
			e.nameOffsets[suffix] = len(data)
		}
		data = append(data, byte(len(label)))
		data = append(data, label...)
	}
	return append(data, 0), nil
}

func (e *messageEncoder) appendQuestion(data []byte, q Question) ([]byte, error) {
	data, err := e.appendName(data, q.Name)
	if err != nil {
		return nil, err
	}
	data = binary.BigEndian.AppendUint16(data, uint16(q.Type))
	data = binary.BigEndian.AppendUint16(data, uint16(q.Class))
	return data, nil
}

func (e *messageEncoder) appendRData(data []byte, typ Type, rdata any) ([]byte, error) {
	switch typ {
	case A:
		ip, ok := rdata.(net.IP)
		if !ok {
			return nil, errors.New("A record data must be net.IP")
		}
		ip = ip.To4()
		if ip == nil {
			return nil, errors.New("A record data must be IPv4")
		}
		return append(data, ip...), nil
	case AAAA:
		ip, ok := rdata.(net.IP)
		if !ok {
			return nil, errors.New("AAAA record data must be net.IP")
		}
		ip = ip.To16()
		if ip == nil || ip.To4() != nil {
			return nil, errors.New("AAAA record data must be IPv6")
		}
		return append(data, ip...), nil
	case CNAME, NS, PTR:
		name, ok := rdata.(string)
		if !ok {
			return nil, errors.New("domain record data must be string")
		}
		return e.appendName(data, name)
	case MX:
		mx, ok := rdata.(MXData)
		if !ok {
			return nil, errors.New("MX record data must be MXData")
		}
		data = binary.BigEndian.AppendUint16(data, mx.Preference)
		return e.appendName(data, mx.Exchange)
	case SOA:
		soa, ok := rdata.(SOAData)
		if !ok {
			return nil, errors.New("SOA record data must be SOAData")
		}
		data, err := e.appendName(data, soa.MName)
		if err != nil {
			return nil, err
		}
		data, err = e.appendName(data, soa.RName)
		if err != nil {
			return nil, err
		}
		data = binary.BigEndian.AppendUint32(data, soa.Serial)
		data = binary.BigEndian.AppendUint32(data, soa.Refresh)
		data = binary.BigEndian.AppendUint32(data, soa.Retry)
		data = binary.BigEndian.AppendUint32(data, soa.Expire)
		data = binary.BigEndian.AppendUint32(data, soa.Minimum)
		return data, nil
	default:
		raw, ok := rdata.([]byte)
		if !ok {
			return nil, errors.New("unknown record data must be []byte")
		}
		return append(data, raw...), nil
	}
}

func (e *messageEncoder) appendRR(data []byte, rr RR) ([]byte, error) {
	data, err := e.appendName(data, rr.Name)
	if err != nil {
		return nil, err
	}

	data = binary.BigEndian.AppendUint16(data, uint16(rr.Type))
	data = binary.BigEndian.AppendUint16(data, uint16(rr.Class))
	data = binary.BigEndian.AppendUint32(data, rr.TTL)
	rdLengthOffset := len(data)
	data = binary.BigEndian.AppendUint16(data, 0)
	rdataStart := len(data)
	data, err = e.appendRData(data, rr.Type, rr.RData)
	if err != nil {
		return nil, err
	}
	if len(data)-rdataStart > 0xffff {
		return nil, errors.New("RR data too long")
	}
	binary.BigEndian.PutUint16(data[rdLengthOffset:rdLengthOffset+2], uint16(len(data)-rdataStart))
	return data, nil
}

func (m Message) Marshal() ([]byte, error) {
	if len(m.Questions) > 0xffff ||
		len(m.Answers) > 0xffff ||
		len(m.Authorities) > 0xffff ||
		len(m.Additionals) > 0xffff {
		return nil, errors.New("too many DNS records")
	}

	data := make([]byte, 12)
	binary.BigEndian.PutUint16(data[0:2], m.ID)

	var flag uint16
	if m.QR {
		flag |= 1 << 15
	}
	flag |= uint16(m.Opcode&0xf) << 11
	if m.AA {
		flag |= 1 << 10
	}
	if m.TC {
		flag |= 1 << 9
	}
	if m.RD {
		flag |= 1 << 8
	}
	if m.RA {
		flag |= 1 << 7
	}
	flag |= uint16(m.Z&0x7) << 4
	flag |= uint16(m.RCode & 0xf)

	binary.BigEndian.PutUint16(data[2:4], flag)
	binary.BigEndian.PutUint16(data[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(data[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(data[8:10], uint16(len(m.Authorities)))
	binary.BigEndian.PutUint16(data[10:12], uint16(len(m.Additionals)))

	encoder := newMessageEncoder()
	for _, q := range m.Questions {
		var err error
		data, err = encoder.appendQuestion(data, q)
		if err != nil {
			return nil, err
		}
	}
	for _, rr := range m.Answers {
		var err error
		data, err = encoder.appendRR(data, rr)
		if err != nil {
			return nil, err
		}
	}
	for _, rr := range m.Authorities {
		var err error
		data, err = encoder.appendRR(data, rr)
		if err != nil {
			return nil, err
		}
	}
	for _, rr := range m.Additionals {
		var err error
		data, err = encoder.appendRR(data, rr)
		if err != nil {
			return nil, err
		}
	}

	return data, nil
}
