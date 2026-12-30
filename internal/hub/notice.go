package hub

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func (s Store) Carrier() (*proto.Carrier, error) {
	var c proto.Carrier
	err := files.ReadJSON(s.path("notice.json"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &c, err
}

// A nil list keeps the last signed sources. An explicit empty list removes them.
func (s Store) SignNotice(keys string, sources []string) (proto.Carrier, proto.Notice, error) {
	var c proto.Carrier
	var n proto.Notice
	unlock, err := s.Lock()
	if err != nil {
		return c, n, err
	}
	defer unlock()
	net, err := s.Network()
	if err != nil {
		return c, n, err
	}
	if net == nil {
		return c, n, errors.New("първо създайте служебната мрежа с nixagentctl network")
	}
	t, err := s.SignedTrust(keys)
	if err != nil {
		return c, n, err
	}
	key, err := files.ReadKey(filepath.Join(keys, "operator.key"))
	if err != nil {
		return c, n, err
	}
	if !bytes.Equal(t.Operator, files.Public(key)) {
		return c, n, errors.New("ключът на оператора е сменен, изпълнете trust")
	}
	trust, err := s.Trust()
	if err != nil {
		return c, n, err
	}
	c.Trust = trust.Envelope
	counter := filepath.Join(keys, "notice.seq")
	var seq uint64
	if err := files.ReadJSON(counter, &seq); err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, n, err
	}
	old, err := s.Carrier()
	if err != nil {
		return c, n, err
	}
	if old != nil && old.Notice != nil {
		// A previous operator can have signed the last notice before a rotation.
		var prev proto.Trust
		if old.Trust != nil && proto.Open(proto.DomainTrust, t.Recovery, *old.Trust, &prev) == nil && prev.Seq <= t.Seq {
			if doc, err := proto.OpenNotice(prev.Operator, *old.Notice); err == nil {
				n = doc
				if sources == nil {
					sources = n.Sources
				}
			}
		}
	}
	if n.Seq == 0 || n.Seq < seq || n.Network != net.Name || !slices.Equal(n.Peers, net.Peers) || !slices.Equal(n.Sources, sources) {
		n = proto.Notice{V: proto.Version, Seq: max(seq, n.Seq) + 1, Created: time.Now().UTC(), Network: net.Name, Peers: net.Peers, Sources: sources}
	}
	if err := n.Validate(); err != nil {
		return c, n, err
	}
	env, err := proto.Sign(proto.DomainNotice, key, n)
	if err != nil {
		return c, n, err
	}
	c.Notice = &env
	// Reserve the number before making a signature visible in the registry.
	if err := files.WriteJSON(counter, n.Seq); err != nil {
		return c, n, err
	}
	return c, n, files.WriteJSON(s.path("notice.json"), c)
}
