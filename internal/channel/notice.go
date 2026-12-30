package channel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

const Kind = 30078
const Tag = "nixagent-notice"
const Relay = "nostr+wss://"

// Only HTTP/1.1 supports a WebSocket upgrade. A relay may also advertise HTTP/2.
var transport = &http.Transport{
	TLSHandshakeTimeout:    10 * time.Second,
	IdleConnTimeout:        time.Minute,
	MaxResponseHeaderBytes: limit,
	TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
}

func client(c *http.Client) *http.Client {
	var tr http.RoundTripper = transport
	if c != nil && c.Transport != nil {
		tr = c.Transport
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func Fetch(ctx context.Context, c *http.Client, source string) []proto.Carrier {
	if !proto.ValidSource(source) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if addr, ok := strings.CutPrefix(source, Relay); ok {
		host, pub, _ := strings.Cut(addr, "/")
		return subscribe(ctx, client(c), host, pub)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", source, nil)
	if err != nil {
		return nil
	}
	res, err := client(c).Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var carrier proto.Carrier
	if err != nil || len(data) > limit || json.Unmarshal(data, &carrier) != nil {
		return nil
	}
	return []proto.Carrier{carrier}
}

func subscribe(ctx context.Context, c *http.Client, host, pub string) []proto.Carrier {
	s, err := upgrade(ctx, c, host)
	if err != nil {
		return nil
	}
	defer s.close()
	filter := map[string]any{"kinds": []int{Kind}, "authors": []string{pub}, "#d": []string{Tag}, "limit": 4}
	req, _ := json.Marshal([]any{"REQ", "notice", filter})
	if s.send(1, req) != nil {
		return nil
	}
	var out []proto.Carrier
	for count := 0; count < 4; {
		data, err := s.read()
		if err != nil {
			return nil
		}
		var msg []json.RawMessage
		if json.Unmarshal(data, &msg) != nil || len(msg) < 2 || string(msg[1]) != `"notice"` {
			continue
		}
		switch string(msg[0]) {
		case `"EOSE"`, `"CLOSED"`:
			return out
		case `"EVENT"`:
			count++
			// A relay can forge or omit events. Only the Ed25519 signatures inside
			// the carrier are authoritative, so we need no Nostr verifier here.
			var event struct{ Content string }
			var carrier proto.Carrier
			if len(msg) == 3 && json.Unmarshal(msg[2], &event) == nil && json.Unmarshal([]byte(event.Content), &carrier) == nil {
				out = append(out, carrier)
			}
		}
	}
	return out
}

func Publish(ctx context.Context, c *http.Client, host, id string, event []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s, err := upgrade(ctx, client(c), host)
	if err != nil {
		return err
	}
	defer s.close()
	if err := s.send(1, event); err != nil {
		return err
	}
	for {
		data, err := s.read()
		if err != nil {
			return err
		}
		var msg []json.RawMessage
		var got string
		if json.Unmarshal(data, &msg) != nil || len(msg) < 3 || string(msg[0]) != `"OK"` || json.Unmarshal(msg[1], &got) != nil || got != id {
			continue
		}
		if string(msg[2]) != "true" {
			return errors.New("сървърът отказа известието")
		}
		return nil
	}
}
