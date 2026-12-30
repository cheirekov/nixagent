// Package channel transfers signed documents independently of the hub.
package channel

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const limit = 64 << 10

var badFrame = errors.New("невалиден отговор по WebSocket")

type socket struct {
	io.WriteCloser
	input  io.LimitedReader
	frames int
	stop   func() bool
}

// Charge every byte on the wire, including headers and interleaved controls.
func newSocket(conn io.ReadWriteCloser) *socket {
	return &socket{WriteCloser: conn, input: io.LimitedReader{R: conn, N: 1 << 20}}
}

func upgrade(ctx context.Context, client *http.Client, host string) (*socket, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
	if err != nil {
		return nil, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(raw[:])
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	// RFC 6455 fixes this hash for the handshake. TLS authenticates the relay.
	digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	conn, ok := res.Body.(io.ReadWriteCloser)
	if res.StatusCode != 101 || !ok || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(res.Header.Get("Connection"), "Upgrade") ||
		res.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) ||
		res.Header.Get("Sec-WebSocket-Extensions") != "" || res.Header.Get("Sec-WebSocket-Protocol") != "" {
		res.Body.Close()
		return nil, errors.New("сървърът отказа WebSocket")
	}
	// The upgraded stream has left net/http, so the deadline must close it too.
	s := newSocket(conn)
	s.stop = context.AfterFunc(ctx, func() { conn.Close() })
	return s, nil
}

func (s *socket) close() {
	s.stop()
	s.Close()
}

// Every client frame, including a pong, needs a fresh mask.
func (s *socket) send(op byte, data []byte) error {
	if len(data) > limit {
		return badFrame
	}
	h := []byte{0x80 | op}
	switch {
	case len(data) < 126:
		h = append(h, 0x80|byte(len(data)))
	case len(data) < 65536:
		h = binary.BigEndian.AppendUint16(append(h, 0xfe), uint16(len(data)))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 0xff), uint64(len(data)))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	h = append(h, mask[:]...)
	for i, b := range data {
		h = append(h, b^mask[i%4])
	}
	_, err := s.Write(h)
	return err
}

func (s *socket) read() ([]byte, error) {
	var msg []byte
	first := true
	for {
		if s.frames >= 4096 || s.input.N < 2 {
			return nil, badFrame
		}
		s.frames++
		var h [2]byte
		if _, err := io.ReadFull(&s.input, h[:]); err != nil {
			return nil, err
		}
		fin, op := h[0]&128 != 0, h[0]&15
		size := uint64(h[1])
		if h[0]&0x70 != 0 || size >= 128 || op >= 8 && (!fin || size > 125) {
			return nil, badFrame
		}
		switch size {
		case 126:
			var n uint16
			if err := binary.Read(&s.input, binary.BigEndian, &n); err != nil || n < 126 {
				return nil, badFrame
			}
			size = uint64(n)
		case 127:
			if err := binary.Read(&s.input, binary.BigEndian, &size); err != nil || size < 65536 {
				return nil, badFrame
			}
		}
		if size > uint64(s.input.N) || size > limit || op < 8 && uint64(len(msg))+size > limit {
			return nil, badFrame
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(&s.input, data); err != nil {
			return nil, err
		}
		switch op {
		case 8:
			if len(data) == 1 || len(data) > 1 && !utf8.Valid(data[2:]) {
				return nil, badFrame
			}
			s.send(8, data)
			return nil, io.EOF
		case 9:
			if err := s.send(10, data); err != nil {
				return nil, err
			}
			continue
		case 10:
			continue
		case 0, 1:
			if (op == 1) != first {
				return nil, badFrame
			}
		default:
			return nil, badFrame
		}
		first = false
		msg = append(msg, data...)
		if fin {
			if !utf8.Valid(msg) {
				return nil, badFrame
			}
			return msg, nil
		}
	}
}
