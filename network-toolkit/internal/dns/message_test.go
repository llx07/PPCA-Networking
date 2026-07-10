package dns

import (
	"bytes"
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

func wireQuestion(labels []string, Type Type, Class Class) []byte {
	data := dnsName(labels...)
	data = binary.BigEndian.AppendUint16(data, uint16(Type))
	data = binary.BigEndian.AppendUint16(data, uint16(Class))
	return data
}

func wireRR(Name []byte, Type Type, Class Class, TTL uint32, RData []byte) []byte {
	data := append([]byte{}, Name...)
	data = binary.BigEndian.AppendUint16(data, uint16(Type))
	data = binary.BigEndian.AppendUint16(data, uint16(Class))
	data = binary.BigEndian.AppendUint32(data, TTL)
	data = binary.BigEndian.AppendUint16(data, uint16(len(RData)))
	return append(data, RData...)
}

func TestMarshalQuery(t *testing.T) {
	msg := NewQuery(0x1234, "www.example.com.", A)

	got, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	want := dnsHeader(0x1234, 0x0000, 1, 0, 0, 0)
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
		Questions: []Question{{
			Name:  "example.com.",
			Type:  A,
			Class: ClassIN,
		}},
		Answers: []RR{{
			Name:  "example.com.",
			Type:  A,
			Class: ClassIN,
			TTL:   60,
			RData: net.IPv4(192, 0, 2, 1),
		}},
		Authorities: []RR{{
			Name:  "example.com.",
			Type:  NS,
			Class: ClassIN,
			TTL:   300,
			RData: "ns1.example.com.",
		}},
		Additionals: []RR{{
			Name:  "ns1.example.com.",
			Type:  A,
			Class: ClassIN,
			TTL:   300,
			RData: net.IPv4(192, 0, 2, 53),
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
	if !reflect.DeepEqual(parsed.Questions, msg.Questions) {
		t.Fatalf("Questions = %#v, want %#v", parsed.Questions, msg.Questions)
	}
	if !parsed.Answers[0].RData.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("answer RData = %#v", parsed.Answers[0].RData)
	}
	if parsed.Authorities[0].RData != "ns1.example.com." {
		t.Fatalf("authority RData = %#v", parsed.Authorities[0].RData)
	}
	if !parsed.Additionals[0].RData.(net.IP).Equal(net.IPv4(192, 0, 2, 53)) {
		t.Fatalf("additional RData = %#v", parsed.Additionals[0].RData)
	}
}

func TestMarshalCompressesRepeatedNameSuffixes(t *testing.T) {
	msg := Message{
		ID: 0x1234,
		Questions: []Question{{
			Name:  "www.example.com.",
			Type:  A,
			Class: ClassIN,
		}},
		Answers: []RR{{
			Name:  "www.example.com.",
			Type:  A,
			Class: ClassIN,
			TTL:   60,
			RData: net.IPv4(192, 0, 2, 1),
		}},
		Authorities: []RR{{
			Name:  "example.com.",
			Type:  NS,
			Class: ClassIN,
			TTL:   60,
			RData: "ns1.example.com.",
		}},
	}

	wire, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if !bytes.Contains(wire, []byte{0xc0, 0x0c}) {
		t.Fatalf("wire = %#v, want pointer to question name at offset 12", wire)
	}
	if !bytes.Contains(wire, []byte{0xc0, 0x10}) {
		t.Fatalf("wire = %#v, want pointer to example.com suffix at offset 16", wire)
	}

	parsed, err := Unmarshal(wire)
	if err != nil {
		t.Fatalf("Unmarshal compressed wire failed: %v", err)
	}
	if parsed.Answers[0].Name != "www.example.com." {
		t.Fatalf("answer name = %q", parsed.Answers[0].Name)
	}
	if parsed.Authorities[0].Name != "example.com." || parsed.Authorities[0].RData != "ns1.example.com." {
		t.Fatalf("authority = %+v", parsed.Authorities[0])
	}
}

func TestMarshalCompressesRDataNames(t *testing.T) {
	msg := Message{
		ID: 0x1234,
		Answers: []RR{
			{Name: "example.com.", Type: MX, Class: ClassIN, TTL: 60, RData: MXData{Preference: 10, Exchange: "mail.example.com."}},
			{Name: "example.com.", Type: SOA, Class: ClassIN, TTL: 60, RData: SOAData{
				MName:   "ns1.example.com.",
				RName:   "hostmaster.example.com.",
				Serial:  1,
				Refresh: 2,
				Retry:   3,
				Expire:  4,
				Minimum: 5,
			}},
		},
	}

	wire, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if got := bytes.Count(wire, []byte{0xc0, 0x0c}); got < 3 {
		t.Fatalf("pointer count to example.com. = %d, want at least 3 in owner and RDATA names; wire = %#v", got, wire)
	}

	parsed, err := Unmarshal(wire)
	if err != nil {
		t.Fatalf("Unmarshal compressed RData failed: %v", err)
	}
	if mx := parsed.Answers[0].RData.(MXData); mx.Exchange != "mail.example.com." {
		t.Fatalf("MX RData = %#v", mx)
	}
	if soa := parsed.Answers[1].RData.(SOAData); soa.MName != "ns1.example.com." || soa.RName != "hostmaster.example.com." {
		t.Fatalf("SOA RData = %#v", soa)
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
	if len(msg.Questions) != 1 || len(msg.Answers) != 2 || len(msg.Authorities) != 0 || len(msg.Additionals) != 0 {
		t.Fatalf("section lengths = %d/%d/%d/%d",
			len(msg.Questions), len(msg.Answers), len(msg.Authorities), len(msg.Additionals))
	}
	if msg.Questions[0] != (Question{Name: "www.example.com.", Type: A, Class: ClassIN}) {
		t.Fatalf("question = %+v", msg.Questions[0])
	}
	if msg.Answers[0].Name != "www.example.com." || msg.Answers[0].Type != A || msg.Answers[0].TTL != 60 {
		t.Fatalf("answer[0] = %+v", msg.Answers[0])
	}
	if !msg.Answers[0].RData.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("answer[0] RData = %#v", msg.Answers[0].RData)
	}
	if msg.Answers[1].Name != "alias.example.com." || msg.Answers[1].Type != CNAME || msg.Answers[1].TTL != 120 {
		t.Fatalf("answer[1] = %+v", msg.Answers[1])
	}
	if msg.Answers[1].RData != "www.example.com." {
		t.Fatalf("answer[1] RData = %#v", msg.Answers[1].RData)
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

	data := dnsHeader(0x1234, 0x8180, 0, 7, 0, 0)
	data = append(data, wireRR(dnsName("a", "example", "com"), A, ClassIN, 60, []byte{192, 0, 2, 1})...)
	data = append(data, wireRR(dnsName("aaaa", "example", "com"), AAAA, ClassIN, 60,
		net.ParseIP("2001:db8::1").To16())...)
	data = append(data, wireRR(dnsName("alias", "example", "com"), CNAME, ClassIN, 60,
		dnsName("target", "example", "com"))...)
	data = append(data, wireRR(dnsName("example", "com"), NS, ClassIN, 60,
		dnsName("ns1", "example", "com"))...)
	data = append(data, wireRR(dnsName("1", "2", "0", "192", "in-addr", "arpa"), PTR, ClassIN, 60,
		dnsName("ptr", "example", "com"))...)
	data = append(data, wireRR(dnsName("example", "com"), MX, ClassIN, 60, mxRData)...)
	data = append(data, wireRR(dnsName("example", "com"), SOA, ClassIN, 60, soaRData)...)

	msg, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if !msg.Answers[0].RData.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("A RData = %#v", msg.Answers[0].RData)
	}
	if !msg.Answers[1].RData.(net.IP).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("AAAA RData = %#v", msg.Answers[1].RData)
	}
	if msg.Answers[2].RData != "target.example.com." {
		t.Fatalf("CNAME RData = %#v", msg.Answers[2].RData)
	}
	if msg.Answers[3].RData != "ns1.example.com." {
		t.Fatalf("NS RData = %#v", msg.Answers[3].RData)
	}
	if msg.Answers[4].RData != "ptr.example.com." {
		t.Fatalf("PTR RData = %#v", msg.Answers[4].RData)
	}
	if mx := msg.Answers[5].RData.(MXData); mx.Preference != 10 || mx.Exchange != "mail.example.com." {
		t.Fatalf("MX RData = %#v", mx)
	}
	wantSOA := SOAData{
		MName:   "ns1.example.com.",
		RName:   "hostmaster.example.com.",
		Serial:  1,
		Refresh: 2,
		Retry:   3,
		Expire:  4,
		Minimum: 5,
	}
	if soa := msg.Answers[6].RData.(SOAData); soa != wantSOA {
		t.Fatalf("SOA RData = %#v, want %#v", soa, wantSOA)
	}

	wire, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal parsed RData failed: %v", err)
	}
	parsed, err := Unmarshal(wire)
	if err != nil {
		t.Fatalf("Unmarshal marshaled RData failed: %v", err)
	}
	if !parsed.Answers[1].RData.(net.IP).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("round-trip AAAA RData = %#v", parsed.Answers[1].RData)
	}
	if parsed.Answers[4].RData != "ptr.example.com." {
		t.Fatalf("round-trip PTR RData = %#v", parsed.Answers[4].RData)
	}
	if mx := parsed.Answers[5].RData.(MXData); mx.Preference != 10 || mx.Exchange != "mail.example.com." {
		t.Fatalf("round-trip MX RData = %#v", mx)
	}
	if soa := parsed.Answers[6].RData.(SOAData); soa != wantSOA {
		t.Fatalf("round-trip SOA RData = %#v, want %#v", soa, wantSOA)
	}
}

func TestMarshalErrors(t *testing.T) {
	tests := []struct {
		Name string
		msg  Message
		err  string
	}{
		{
			Name: "empty label",
			msg: Message{Questions: []Question{{
				Name:  "bad..example",
				Type:  A,
				Class: ClassIN,
			}}},
			err: "invalid DNS label",
		},
		{
			Name: "long label",
			msg: Message{Questions: []Question{{
				Name:  strings.Repeat("a", 64) + ".example",
				Type:  A,
				Class: ClassIN,
			}}},
			err: "invalid DNS label",
		},
		{
			Name: "rr data too long",
			msg: Message{Answers: []RR{{
				Name:  "example.com",
				Type:  Type(65000),
				Class: ClassIN,
				RData: make([]byte, 0x10000),
			}}},
			err: "RR data too long",
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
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
		Name string
		data []byte
		err  string
	}{
		{
			Name: "short header",
			data: []byte{1, 2, 3},
			err:  "DNS message too short",
		},
		{
			Name: "truncated question",
			data: dnsHeader(1, 0, 1, 0, 0, 0),
			err:  "name data too short",
		},
		{
			Name: "truncated label",
			data: append(dnsHeader(1, 0, 1, 0, 0, 0), 3, 'w', 'w'),
			err:  "name data too short",
		},
		{
			Name: "invalid label",
			data: append(dnsHeader(1, 0, 1, 0, 0, 0), 0x40, 0),
			err:  "invalid name label",
		},
		{
			Name: "truncated rr data",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				0, 0, byte(A), 0, byte(ClassIN), 0, 0, 0, 0, 0, 4, 192, 0, 2),
			err: "RR data too short",
		},
		{
			Name: "bad A length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), A, ClassIN, 60, []byte{192, 0, 2})...),
			err: "A record data length must be 4",
		},
		{
			Name: "bad AAAA length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), AAAA, ClassIN, 60, []byte{192, 0, 2, 1})...),
			err: "AAAA record data length must be 16",
		},
		{
			Name: "bad MX length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), MX, ClassIN, 60, []byte{0, 10})...),
			err: "MX record data too short",
		},
		{
			Name: "bad SOA length",
			data: append(dnsHeader(1, 0, 0, 1, 0, 0),
				wireRR(dnsName("example", "com"), SOA, ClassIN, 60,
					append(dnsName("ns1", "example", "com"), dnsName("hostmaster", "example", "com")...))...),
			err: "SOA record data too short",
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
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
