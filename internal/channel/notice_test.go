package channel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestHTTPS(t *testing.T) {
	var redirected atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			fmt.Fprint(w, `{"notice":{"payload":"YQ=="}}`)
		case "/large":
			fmt.Fprint(w, "{}"+strings.Repeat(" ", limit))
		case "/redirect":
			http.Redirect(w, r, "/other", 302)
		default:
			redirected.Store(true)
		}
	}))
	defer srv.Close()
	for path, size := range map[string]int{"/ok": 1, "/large": 0, "/redirect": 0} {
		if got := Fetch(context.Background(), srv.Client(), srv.URL+path); len(got) != size || size == 1 && string(got[0].Notice.Payload) != "a" {
			t.Fatal(path, got)
		}
	}
	if redirected.Load() {
		t.Fatal("последвано е пренасочване")
	}
	if len(Fetch(context.Background(), http.DefaultClient, srv.URL+"/ok")) != 0 {
		t.Fatal("приет е недоверен сертификат")
	}
}

func clientFrame(t *testing.T, r io.Reader, op byte) string {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || h[0] != 128+op || h[1] < 128 {
		t.Errorf("рамка %x: %v", h, err)
		return ""
	}
	size := uint16(h[1] & 127)
	if size == 126 {
		binary.Read(r, binary.BigEndian, &size)
	}
	var mask [4]byte
	io.ReadFull(r, mask[:])
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		t.Error(err)
	}
	for i := range data {
		data[i] ^= mask[i%4]
	}
	return string(data)
}

func TestRelay(t *testing.T) {
	pub := strings.Repeat("a", 64)
	done := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		rw, close := handshake(t, w, r)
		defer close()
		req := clientFrame(t, rw, 1)
		for _, field := range []string{`"REQ"`, `"kinds":[30078]`, `"authors":["` + pub + `"]`, `"#d":["nixagent-notice"]`, `"limit":4`} {
			if !strings.Contains(req, field) {
				t.Error(req)
			}
		}
		carrier, _ := json.Marshal(proto.Carrier{Notice: &proto.Envelope{Payload: []byte("тест")}})
		data, _ := json.Marshal([]any{"EVENT", "notice", map[string]string{"content": string(carrier)}})
		rw.Write([]byte{1, 8})
		rw.Write(data[:8])
		rw.Write([]byte{137, 1, 'p'})
		rw.Flush()
		if clientFrame(t, rw, 10) != "p" {
			t.Error("липсва pong")
		}
		rw.Write([]byte{128, byte(len(data) - 8)})
		rw.Write(data[8:])
		eose := `["EOSE","notice"]`
		rw.Write([]byte{129, byte(len(eose))})
		rw.WriteString(eose)
		rw.Flush()
		// EOSE must end the read even when the relay keeps its socket open.
		rw.ReadByte()
	}))
	defer srv.Close()
	source := Relay + strings.TrimPrefix(srv.URL, "https://") + "/" + pub
	got := Fetch(context.Background(), srv.Client(), source)
	if len(got) != 1 || got[0].Notice == nil || string(got[0].Notice.Payload) != "тест" {
		t.Fatal(got)
	}
	<-done
}

func handshake(t *testing.T, w http.ResponseWriter, r *http.Request) (*bufio.ReadWriter, func()) {
	t.Helper()
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return nil, func() {}
	}
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	digest := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(digest[:]))
	rw.Flush()
	return rw, func() { conn.Close() }
}

func TestPublish(t *testing.T) {
	for _, ok := range []bool{false, true} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw, close := handshake(t, w, r)
			defer close()
			if clientFrame(t, rw, 1) != `["EVENT",{}]` {
				t.Error("грешно събитие")
			}
			for _, id := range []string{"other", "our"} {
				msg := fmt.Sprintf(`["OK","%s",%t,""]`, id, ok)
				rw.Write([]byte{129, byte(len(msg))})
				rw.WriteString(msg)
			}
			rw.Flush()
		}))
		host := strings.TrimPrefix(srv.URL, "https://")
		err := Publish(context.Background(), srv.Client(), host, "our", []byte(`["EVENT",{}]`))
		srv.Close()
		if (err == nil) != ok {
			t.Fatal(err)
		}
	}
}

type reader struct{ *bytes.Reader }

func (reader) Close() error                { return nil }
func (reader) Write(p []byte) (int, error) { return len(p), nil }

func TestFrameLimits(t *testing.T) {
	for _, frame := range [][]byte{{129, 128}, {0x80, 0}, {9, 0}, {0x81, 1, 255}, {0x81, 127, 0, 0, 0, 0, 0, 1, 0, 1}, {0x81, 126, 0, 1}} {
		s := newSocket(reader{bytes.NewReader(frame)})
		if _, err := s.read(); err != badFrame {
			t.Error(frame, err)
		}
	}
}

func TestRelayBudget(t *testing.T) {
	// Even ignored text and empty control frames cost work on every read.
	text := append([]byte{0x81, 126, 255, 252}, make([]byte, 65532)...)
	pong := []byte{0x8a, 0}
	for _, test := range []struct {
		frame []byte
		count int
	}{
		{text, 16}, {pong, 4096},
	} {
		data := append(bytes.Repeat(test.frame, test.count), 0x81, 0)
		s := newSocket(reader{bytes.NewReader(data)})
		if len(test.frame) > 2 {
			for range test.count {
				if _, err := s.read(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := s.read(); err != badFrame {
			t.Fatal("превишен лимит на връзката", err)
		}
	}
}
