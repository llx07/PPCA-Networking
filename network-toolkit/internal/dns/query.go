package dns

import (
	"fmt"
	"net"
	"time"
)

const defaultPort = 53

func Query(server net.IP, msg Message) (Message, error) {
	wire, err := msg.Marshal()
	if err != nil {
		return Message{}, err
	}

	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{
		IP:   server,
		Port: defaultPort,
	})
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()

	if _, err := conn.Write(wire); err != nil {
		return Message{}, err
	}

	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return Message{}, err
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return Message{}, err
	}

	resp, err := Unmarshal(buf[:n])
	if err != nil {
		return Message{}, err
	}
	if resp.ID != msg.ID {
		return Message{}, fmt.Errorf("dns response id mismatch: got %d, want %d", resp.ID, msg.ID)
	}

	// TODO handle TC here
	return resp, nil
}
