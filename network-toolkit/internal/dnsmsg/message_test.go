package dnsmsg

import (
	"encoding/binary"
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

func wireQuestion(labels []string, typ, class uint16) []byte {
	data := dnsName(labels...)
	data = binary.BigEndian.AppendUint16(data, typ)
	data = binary.BigEndian.AppendUint16(data, class)
	return data
}

func wireRR(name []byte, typ, class uint16, ttl uint32, rdata []byte) []byte {
	data := append([]byte{}, name...)
	data = binary.BigEndian.AppendUint16(data, typ)
	data = binary.BigEndian.AppendUint16(data, class)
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
			class: 1,
		}},
	}

	got, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	want := dnsHeader(0x1234, 0x0100, 1, 0, 0, 0)
	want = append(want, wireQuestion([]string{"www", "example", "com"}, A, 1)...)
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
			class: 1,
		}},
		answers: []RR{{
			name:  "example.com.",
			typ:   A,
			class: 1,
			ttl:   60,
			data:  []byte{192, 0, 2, 1},
		}},
		authorities: []RR{{
			name:  "example.com.",
			typ:   NS,
			class: 1,
			ttl:   300,
			data:  dnsName("ns1", "example", "com"),
		}},
		additionals: []RR{{
			name:  "ns1.example.com.",
			typ:   A,
			class: 1,
			ttl:   300,
			data:  []byte{192, 0, 2, 53},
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
	if !reflect.DeepEqual(parsed.answers, msg.answers) {
		t.Fatalf("answers = %#v, want %#v", parsed.answers, msg.answers)
	}
	if !reflect.DeepEqual(parsed.authorities, msg.authorities) {
		t.Fatalf("authorities = %#v, want %#v", parsed.authorities, msg.authorities)
	}
	if !reflect.DeepEqual(parsed.additionals, msg.additionals) {
		t.Fatalf("additionals = %#v, want %#v", parsed.additionals, msg.additionals)
	}
}

func TestUnmarshalCompressedResponse(t *testing.T) {
	data := dnsHeader(0x1234, 0x8180, 1, 2, 0, 0)
	data = append(data, wireQuestion([]string{"www", "example", "com"}, A, 1)...)

	compressedQuestionName := []byte{0xc0, 0x0c}
	data = append(data, wireRR(compressedQuestionName, A, 1, 60, []byte{192, 0, 2, 1})...)
	data = append(data, wireRR(dnsName("alias", "example", "com"), CNAME, 1, 120, compressedQuestionName)...)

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
	if msg.questions[0] != (Question{name: "www.example.com.", typ: A, class: 1}) {
		t.Fatalf("question = %+v", msg.questions[0])
	}
	if msg.answers[0].name != "www.example.com." || msg.answers[0].typ != A || msg.answers[0].ttl != 60 {
		t.Fatalf("answer[0] = %+v", msg.answers[0])
	}
	if got := binary.BigEndian.Uint32(msg.answers[0].data); got != 0xc0000201 {
		t.Fatalf("answer[0] data = %#x", got)
	}
	if msg.answers[1].name != "alias.example.com." || msg.answers[1].typ != CNAME || msg.answers[1].ttl != 120 {
		t.Fatalf("answer[1] = %+v", msg.answers[1])
	}
	if !reflect.DeepEqual(msg.answers[1].data, compressedQuestionName) {
		t.Fatalf("answer[1] data = %#v", msg.answers[1].data)
	}

	data[len(data)-1] = 0xff
	if msg.answers[1].data[1] != 0x0c {
		t.Fatal("RR data aliases input buffer")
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
				class: 1,
			}}},
			err: "invalid DNS label",
		},
		{
			name: "long label",
			msg: Message{questions: []Question{{
				name:  strings.Repeat("a", 64) + ".example",
				typ:   A,
				class: 1,
			}}},
			err: "invalid DNS label",
		},
		{
			name: "rr data too long",
			msg: Message{answers: []RR{{
				name:  "example.com",
				typ:   A,
				class: 1,
				data:  make([]byte, 0x10000),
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
				0, 0, A, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2),
			err: "RR data too short",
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
	data := append(dnsHeader(1, 0, 1, 0, 0, 0), 0xc0, 0x0c, 0, A, 0, 1)

	_, err := Unmarshal(data)
	if err == nil {
		t.Fatal("Unmarshal succeeded, want error")
	}
	if !strings.Contains(err.Error(), "name recursion too deep") {
		t.Fatalf("error = %q", err)
	}
}
