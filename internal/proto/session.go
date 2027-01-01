package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// SessionProtocol is the value of the Upgrade header between agent and hub.
const SessionProtocol = "nixagent-session/1"

// SessionHelloLimit is the longest first line of a session.
const SessionHelloLimit = 4 << 10

// SessionHello is the first line that a machine sends in a support session. The
// machine signs its SSH host key, so the hub in the middle cannot replace it.
type SessionHello struct {
	V       int    `json:"v"`
	Machine string `json:"machine"`
	// Order is the hash of the signed order, so the line is valid for one session.
	Order   []byte `json:"order"`
	HostKey string `json:"host_key"`
}

// ValidHostKey accepts exactly one Ed25519 key without options or a comment.
func ValidHostKey(s string) bool {
	text, ok := strings.CutPrefix(s, "ssh-ed25519 ")
	if !ok {
		return false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	head := []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
	return err == nil && base64.StdEncoding.EncodeToString(data) == text &&
		bytes.HasPrefix(data, head) && len(data) == len(head)+ed25519.PublicKeySize
}

func orderHash(order Envelope) []byte {
	sum := sha256.Sum256(order.Payload)
	return sum[:]
}

// SignSession returns the first line of a session, without its end.
func SignSession(key ed25519.PrivateKey, machine, hostKey string, order Envelope) ([]byte, error) {
	if !ValidHostKey(hostKey) {
		return nil, errors.New("невалиден SSH ключ на машината")
	}
	env, err := Sign(DomainSession, key, SessionHello{V: Version, Machine: machine, Order: orderHash(order), HostKey: hostKey})
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

// OpenSession returns the SSH host key that this machine signed for this order.
func OpenSession(pub []byte, machine string, order Envelope, line []byte) (string, error) {
	var env Envelope
	if err := DecodeStrict(line, &env); err != nil {
		return "", err
	}
	var h SessionHello
	if err := Open(DomainSession, pub, env, &h); err != nil {
		return "", err
	}
	if h.V != Version || h.Machine != machine || !bytes.Equal(h.Order, orderHash(order)) || !ValidHostKey(h.HostKey) {
		return "", errors.New("документът е за друга сесия")
	}
	return h.HostKey, nil
}
