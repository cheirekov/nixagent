package proto

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Notice struct {
	V       int       `json:"v"`
	Seq     uint64    `json:"seq"`
	Created time.Time `json:"created"`
	Network string    `json:"network"`
	Peers   []string  `json:"peers"`
	Sources []string  `json:"sources"`
}

// Trust can carry a change of operator to machines that missed the rotation.
type Carrier struct {
	Trust  *Envelope `json:"trust,omitempty"`
	Notice *Envelope `json:"notice,omitempty"`
}

const HostPort = `(?:[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*\.?|\[[0-9A-Fa-f:]{2,39}\])(?::[0-9]{1,5})?`

var (
	peerURL   = regexp.MustCompile(`^(?:tcp|udp|ws|wss|quic|wg)://` + HostPort + `$`)
	sourceURL = regexp.MustCompile(`^(?:https://` + HostPort + `(?:/[A-Za-z0-9._~-]+)+/?|nostr\+wss://` + HostPort + `/[0-9a-f]{64})$`)
)

func validHost(s string, requirePort bool) bool {
	u, err := url.Parse(s)
	if err != nil || len(u.Hostname()) > 253 {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() {
			return false
		}
	}
	if u.Port() == "" {
		return !requirePort
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port != 0
}

func ValidPeer(s string) bool { return peerURL.MatchString(s) && validHost(s, true) }
func ValidSource(s string) bool {
	return len(s) <= 1024 && sourceURL.MatchString(s) && validHost(s, false)
}

func (n Notice) Validate() error {
	if n.V != Version || n.Seq == 0 || n.Network == "" || len(n.Peers) > 8 || len(n.Sources) > 8 {
		return errors.New("невалидно известие за служебната мрежа")
	}
	for _, p := range n.Peers {
		if !ValidPeer(p) {
			return errors.New("невалиден адрес за среща")
		}
	}
	for _, s := range n.Sources {
		if !ValidSource(s) {
			return errors.New("невалиден източник на известия")
		}
	}
	return nil
}

// For tells whether the notice already describes this network.
func (n Notice) For(network string, peers []string) bool {
	return n.Network == network && slices.Equal(n.Peers, peers)
}

func OpenNotice(operator []byte, env Envelope) (Notice, error) {
	var n Notice
	if err := Open(DomainNotice, operator, env, &n); err != nil {
		return n, err
	}
	return n, n.Validate()
}
