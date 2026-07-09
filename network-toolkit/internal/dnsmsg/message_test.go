package dnsmsg

import (
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"testing"
)

func dnsHeader(id, flags, qd, an, ns, ar uint16) []byte {
	data := make([]byte, 12)
	binary.BigEndian.PutUint16(data[0:2], id)
	binary.BigEndian.PutUint16(data[2:4], flags)
	binary.BigEndian.PutUint16(data[4:6], qd)
	binary.BigEndian.PutUint16(data[6:8], an)
	binary.BigEndian.PutUint16(data[8:10], ns)
	binary.BigEndian.PutUint16(data[10:12], ar)
	return data
}

func dnsName(labels ...string) []byte {
	var data []byte
	for _, label := range labels {
		data = append(data, byte(len(label)))
		data = append(data, label...)
	}
	return append(data, 0)
}

func wireQuestion(labels []string, typ Type, class Class) []byte {
	data := dnsName(labels...)
	data = binary.BigEndian.AppendUint16(data, uint16(typ))
	data = binary.BigEndian.AppendUint16(data, uint16(class))
	return data
}

func wireRR(name []byte, typ Type, class Class, ttl uint32, rdata []byte) []byte {
	data := append([]byte{}, name...)
	data = binary.BigEndian.AppendUint16(data, uint16(typ))
	data = binary.BigEndian.AppendUint16(data, uint16(class))
	data = binary.BigEndian.AppendUint32(data, ttl)
	data = binary.BigEndian.AppendUint16(data, uint16(len(rdata)))
	return append(data, rdata...)
}

func TestMarshalQuery(t *testing.T) {
	msg := Message{
		ID:     0x1234,
		RD:     true,
		Opcode: OpcodeQuery,
		questions: []Question{{
			name:  "www.example.com.",
			typ:   A,
			class: ClassIN,
		}},
	}

	got, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	want := dnsHeader(0x1234, 0x0100, 1, 0, 0, 0)
	want = append(want, wireQuestion([]string{"www", "example", "com"}, A, ClassIN)...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("wire = %#v, want %#v", got, want)
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	msg := Message{
		ID:    0xbeef,
		QR:    true,
		AA:    true,
		RD:    true,
		RA:    true,
		RCode: NOERROR,
		questions: []Question{{
			name:  "example.com.",
			typ:   A,
			class: ClassIN,
		}},
		answers: []RR{{
			name:  "example.com.",
			typ:   A,
			class: ClassIN,
			ttl:   60,
			rdata: net.IPv4(192, 0, 2, 1),
		}},
		authorities: []RR{{
			name:  "example.com.",
			typ:   NS,
			class: ClassIN,
			ttl:   300,
			rdata: "ns1.example.com.",
		}},
		additionals: []RR{{
			name:  "ns1.example.com.",
			typ:   A,
			class: ClassIN,
			ttl:   300,
			rdata: net.IPv4(192, 0, 2, 53),
		}},
	}

	wire, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	parsed, err := Unmarshal(wire)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if parsed.ID != msg.ID || !parsed.QR || !parsed.AA || !parsed.RD || !parsed.RA || parsed.RCode != msg.RCode {
		t.Fatalf("parsed header = %+v", parsed)
	}
	if !reflect.DeepEqual(parsed.questions, msg.questions) {
		t.Fatalf("questions = %#v, want %#v", parsed.questions, msg.questions)
	}
	if !parsed.answers[0].rdata.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("answer rdata = %#v", parsed.answers[0].rdata)
	}
	if parsed.authorities[0].rdata != "ns1.example.com." {
		t.Fatalf("authority rdata = %#v", parsed.authorities[0].rdata)
	}
	if !parsed.additionals[0].rdata.(net.IP).Equal(net.IPv4(192, 0, 2, 53)) {
		t.Fatalf("additional rdata = %#v", parsed.additionals[0].rdata)
	}
}

func TestUnmarshalCompressedResponse(t *testing.T) {
	data := dnsHeader(0x1234, 0x8180, 1, 2, 0, 0)
	data = append(data, wireQuestion([]string{"www", "example", "com"}, A, ClassIN)...)

	compressedQuestionName := []byte{0xc0, 0x0c}
	data = append(data, wireRR(compressedQuestionName, A, ClassIN, 60, []byte{192, 0, 2, 1})...)
	data = append(data, wireRR(dnsName("alias", "example", "com"), CNAME, ClassIN, 120, compressedQuestionName)...)

	msg, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if msg.ID != 0x1234 || !msg.QR || msg.Opcode != OpcodeQuery || !msg.RD || !msg.RA || msg.RCode != NOERROR {
		t.Fatalf("header = %+v", msg)
	}
	if len(msg.questions) != 1 || len(msg.answers) != 2 || len(msg.authorities) != 0 || len(msg.additionals) != 0 {
		t.Fatalf("section lengths = %d/%d/%d/%d",
			len(msg.questions), len(msg.answers), len(msg.authorities), len(msg.additionals))
	}
	if msg.questions[0] != (Question{name: "www.example.com.", typ: A, class: ClassIN}) {
		t.Fatalf("question = %+v", msg.questions[0])
	}
	if msg.answers[0].name != "www.example.com." || msg.answers[0].typ != A || msg.answers[0].ttl != 60 {
		t.Fatalf("answer[0] = %+v", msg.answers[0])
	}
	if !msg.answers[0].rdata.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("answer[0] rdata = %#v", msg.answers[0].rdata)
	}
	if msg.answers[1].name != "alias.example.com." || msg.answers[1].typ != CNAME || msg.answers[1].ttl != 120 {
		t.Fatalf("answer[1] = %+v", msg.answers[1])
	}
	if msg.answers[1].rdata != "www.example.com." {
		t.Fatalf("answer[1] rdata = %#v", msg.answers[1].rdata)
	}
}

func TestRDataTypes(t *testing.T) {
	soaRData := dnsName("ns1", "example", "com")
	soaRData = append(soaRData, dnsName("hostmaster", "example", "com")...)
	soaRData = binary.BigEndian.AppendUint32(soaRData, 1)
	soaRData = binary.BigEndian.AppendUint32(soaRData, 2)
	soaRData = binary.BigEndian.AppendUint32(soaRData, 3)
	soaRData = binary.BigEndian.AppendUint32(soaRData, 4)
	soaRData = binary.BigEndian.AppendUint32(soaRData, 5)

	mxRData := binary.BigEndian.AppendUint16(nil, 10)
	mxRData = append(mxRData, dnsName("mail", "example", "com")...)

	data := dnsHeader(0x1234, 0x8180, 0, 6, 0, 0)
	data = append(data, wireRR(dnsName("a", "example", "com"), A, ClassIN, 60, []byte{192, 0, 2, 1})...)
	data = append(data, wireRR(dnsName("aaaa", "example", "com"), AAAA, ClassIN, 60,
		net.ParseIP("2001:db8::1").To16())...)
	data = append(data, wireRR(dnsName("alias", "example", "com"), CNAME, ClassIN, 60,
		dnsName("target", "example", "com"))...)
	data = append(data, wireRR(dnsName("example", "com"), NS, ClassIN, 60,
		dnsName("ns1", "example", "com"))...)
	data = append(data, wireRR(dnsName("example", "com"), MX, ClassIN, 60, mxRData)...)
	data = append(data, wireRR(dnsName("example", "com"), SOA, ClassIN, 60, soaRData)...)

	msg, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if !msg.answers[0].rdata.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("A rdata = %#v", msg.answers[0].rdata)
	}
	if !msg.answers[1].rdata.(net.IP).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("AAAA rdata = %#v", msg.answers[1].rdata)
	}
	if msg.answers[2].rdata != "target.example.com." {
		t.Fatalf("CNAME rdata = %#v", msg.answers[2].rdata)
	}
	if msg.answers[3].rdata != "ns1.example.com." {
		t.Fatalf("NS rdata = %#v", msg.answers[3].rdata)
	}
	if mx := msg.answers[4].rdata.(MXData); mx.preference != 10 || mx.exchange != "mail.example.com." {
		t.Fatalf("MX rdata = %#v", mx)
	}
	wantSOA := SOAData{
		mname:   "ns1.example.com.",
		rname:   "hostmaster.example.com.",
		serial:  1,
		refresh: 2,
		retry:   3,
		expire:  4,
		minimum: 5,
	}
	if soa := msg.answers[5].rdata.(SOAData); soa != wantSOA {
		t.Fatalf("SOA rdata = %#v, want %#v", soa, wantSOA)
	}

	wire, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal parsed RData failed: %v", err)
	}
	parsed, err := Unmarshal(wire)
	if err != nil {
		t.Fatalf("Unmarshal marshaled RData failed: %v", err)
	}
	if !parsed.answers[1].rdata.(net.IP).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("round-trip AAAA rdata = %#v", parsed.answers[1].rdata)
	}
	if mx := parsed.answers[4].rdata.(MXData); mx.preference != 10 || mx.exchange != "mail.example.com." {
		t.Fatalf("round-trip MX rdata = %#v", mx)
	}
	if soa := parsed.answers[5].rdata.(SOAData); soa != wantSOA {
		t.Fatalf("round-trip SOA rdata = %#v, want %#v", soa, wantSOA)
	}
}

func TestMarshalErrors(t *testing.T) {
	tests := []struct {
		name string
		msg  Message
		err  string
	}{
		{
			name: "empty label",
			msg: Message{questions: []Question{{
				name:  "bad..example",
				typ:   A,
				class: ClassIN,
			}}},
			err: "invalid DNS label",
		},
		{
			name: "long label",
			msg: Message{questions: []Question{{
				name:  strings.Repeat("a", 64) + ".example",
				typ:   A,
				class: ClassIN,
			}}},
			err: "invalid DNS label",
		},
		{
			name: "rr data too long",
			msg: Message{answers: []RR{{
				name:  "example.com",
				typ:   Type(65000),
				class: ClassIN,
				rdata: make([]byte, 0x10000),
			}}},
			err: "RR data too long",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.msg.Marshal()
			if err == nil {
				t.Fatal("Marshal succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.err) {
				t.Fatalf("error = %q, want substring %q", err, tt.err)
			}
		})
	}
}

func TestUnmarshalErrors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		err  string
	}{
		{
			name: "short header",
			data: []byte{1, 2, 3},
			err:  "DNS message too short",
		},
		{
			name: "truncated question",
			data: dnsHeader(1, 0, 1, 0, 0, 0),
			err:  "name data too short",
		},
		{
			name: "truncated label",
			data: append(dnsHeader(1, 0, 1, 0, 0, 0), 3, 'w', 'w'),
			err:  "name data too short",
		},
		{
			name: "invalid label",
			data: append(dnsHeader(1, 0, 1, 0, 0, 0), 0x40, 0),
			err:  "invalid name label",
		},
		{
			name: "truncated rr data",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				0, 0, byte(A), 0, byte(ClassIN), 0, 0, 0, 0, 0, 4, 192, 0, 2),
			err: "RR data too short",
		},
		{
			name: "bad A length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), A, ClassIN, 60, []byte{192, 0, 2})...),
			err: "A record data length must be 4",
		},
		{
			name: "bad AAAA length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), AAAA, ClassIN, 60, []byte{192, 0, 2, 1})...),
			err: "AAAA record data length must be 16",
		},
		{
			name: "bad MX length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), MX, ClassIN, 60, []byte{0, 10})...),
			err: "MX record data too short",
		},
		{
			name: "bad SOA length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), SOA, ClassIN, 60,
					append(dnsName("ns1", "example", "com"), dnsName("hostmaster", "example", "com")...))...),
			err: "SOA record data too short",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Unmarshal(tt.data)
			if err == nil {
				t.Fatal("Unmarshal succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.err) {
				t.Fatalf("error = %q, want substring %q", err, tt.err)
			}
		})
	}
}

func TestUnmarshalRejectsPointerLoop(t *testing.T) {
	data := append(dnsHeader(1, 0, 1, 0, 0, 0), 0xc0, 0x0c, 0, byte(A), 0, byte(ClassIN))

	_, err := Unmarshal(data)
	if err == nil {
		t.Fatal("Unmarshal succeeded, want error")
	}
	if !strings.Contains(err.Error(), "name recursion too deep") {
		t.Fatalf("error = %q", err)
	}
}
