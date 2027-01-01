package proto

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestSessionHello(t *testing.T) {
	blob := func(n int) string {
		return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), make([]byte, n)...))
	}
	host := blob(32)
	for _, bad := range []string{"", host + " x", host + "\n* ssh-ed25519 AAAA", " " + host, blob(31), blob(33), "ssh-rsa " + host[12:], "@cert-authority " + host} {
		if ValidHostKey(bad) {
			t.Errorf("прието %q", bad)
		}
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	other, evil, _ := ed25519.GenerateKey(nil)
	order := Envelope{Payload: []byte("order")}
	line, err := SignSession(key, "m1", host, order)
	if err != nil || len(line) >= SessionHelloLimit {
		t.Fatal(err, len(line))
	}
	if got, err := OpenSession(pub, "m1", order, line); err != nil || got != host {
		t.Fatal(got, err)
	}
	forged, _ := SignSession(evil, "m1", host, order)
	for name, err := range map[string]error{
		"чужд ключ":      second(OpenSession(pub, "m1", order, forged)),
		"друга машина":   second(OpenSession(pub, "m2", order, line)),
		"друга поръчка":  second(OpenSession(pub, "m1", Envelope{Payload: []byte("x")}, line)),
		"друга проверка": second(OpenSession(other, "m1", order, line)),
		"без документ":   second(OpenSession(pub, "m1", order, []byte("SSH-2.0-x"))),
	} {
		if err == nil {
			t.Error("прието: " + name)
		}
	}
}

func second(_ string, err error) error { return err }
