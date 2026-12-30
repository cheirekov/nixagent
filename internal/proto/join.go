package proto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// JoinCode lets several machines ask for access. It grants nothing by itself.
// The administrator approves every machine and only then it gets an invitation.
type JoinCode struct {
	V       int          `json:"v"`
	Code    string       `json:"code"`
	Secret  string       `json:"secret"`
	Trust   Trust        `json:"trust"`
	Network *JoinNetwork `json:"network,omitempty"`
}

// JoinNetwork is a temporary place in the service network, shared by the waiting machines.
type JoinNetwork struct {
	Name       string `json:"name"`
	Credential string `json:"credential"`
}

const (
	JoinPending  = "pending"
	JoinApproved = "approved"
	JoinRejected = "rejected"
)

type JoinRequest struct {
	V        int    `json:"v"`
	Code     string `json:"code"`
	Secret   string `json:"secret"`
	Hostname string `json:"hostname"`
	Hardware string `json:"hardware"`
	OS       string `json:"os"`
}

type JoinResponse struct {
	V     int    `json:"v"`
	State string `json:"state"`
	// Invite and the machine's own network access are present after approval.
	Invite     string `json:"invite,omitempty"`
	Address    string `json:"address,omitempty"`
	Credential string `json:"credential,omitempty"`
}

// JoinCheck is derived from the machine's key. A person compares it on both
// screens before approving.
func JoinCheck(key []byte) string {
	sum := sha256.Sum256(append([]byte("nixagent/join\x00"), key...))
	h := hex.EncodeToString(sum[:6])
	return h[:4] + "-" + h[4:8] + "-" + h[8:]
}

const joinPrefix = "nixagentjoin1."

func (c JoinCode) Encode() (string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return joinPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func ParseJoinCode(s string) (JoinCode, error) {
	var c JoinCode
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, joinPrefix) {
		return c, errors.New("това не е код за присъединяване към nixagent")
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, joinPrefix))
	if err != nil {
		return c, errors.New("кодът е непълен или повреден")
	}
	if err := DecodeStrict(data, &c); err != nil {
		return c, err
	}
	if c.V != Version || c.Code == "" || c.Secret == "" {
		return c, errors.New("неподдържан код за присъединяване")
	}
	return c, c.Trust.Validate()
}

// SameKeys tells whether two documents trust the same administrator.
func (t Trust) SameKeys(o Trust) bool {
	return bytes.Equal(t.Hub, o.Hub) && bytes.Equal(t.Release, o.Release) &&
		bytes.Equal(t.Operator, o.Operator) && bytes.Equal(t.Recovery, o.Recovery)
}
