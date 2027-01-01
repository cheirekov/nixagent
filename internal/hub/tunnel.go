package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// OpenSession signs a session for this machine and waits for it. The returned
// order is the one that the first line of the machine has to name.
func (s Admin) OpenSession(ctx context.Context, m Machine, valid time.Duration, key ed25519.PrivateKey) (io.ReadWriteCloser, proto.Envelope, error) {
	var conn io.ReadWriteCloser
	var order proto.Envelope
	_, err := s.order(m.ID, proto.ActionSession, 0, "", valid, key, func(env proto.Envelope) (err error) {
		order = env
		conn, err = s.Registry.OpenSession(ctx, env)
		return err
	})
	return conn, order, err
}

// SessionHost is the name under which ssh looks for the key of a machine.
func SessionHost(id string) string { return "nixagent-" + id }

// SessionHosts is a file for one machine in the format of known_hosts.
func SessionHosts(keys, id string) string { return filepath.Join(keys, "session-hosts", id) }

func lockSessionHosts(keys string) (func(), error) {
	dir := filepath.Dir(SessionHosts(keys, "lock"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return files.Lock(filepath.Join(dir, "lock"))
}

// PinSession remembers the SSH key that the machine has signed. Another key is
// refused until a person forgets the old one, also after a new enrolment. So
// neither the registry nor an agent that was taken over can replace a known
// server. It reports whether the key is new here.
func PinSession(keys string, m Machine, hostKey string) (bool, error) {
	if !machineID.MatchString(m.ID) || len(m.Key) != ed25519.PublicKeySize || !proto.ValidHostKey(hostKey) {
		return false, errors.New("невалиден SSH ключ или машина")
	}
	unlock, err := lockSessionHosts(keys)
	if err != nil {
		return false, err
	}
	defer unlock()
	line := fmt.Sprintf("%s %s agent:%s\n", SessionHost(m.ID), hostKey, base64.StdEncoding.EncodeToString(m.Key))
	old, err := os.ReadFile(SessionHosts(keys, m.ID))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return true, files.Write(SessionHosts(keys, m.ID), []byte(line))
	case err != nil:
		return false, err
	case bytes.Equal(old, []byte(line)):
		return false, nil
	}
	what := "сервизният SSH ключ на машината е сменен"
	if strings.HasPrefix(string(old), SessionHost(m.ID)+" "+hostKey+" ") {
		what = "машината е регистрирана наново с друг ключ"
	}
	return false, fmt.Errorf("%s: %s. Ако знаете защо, приемете го с nixagentctl ssh-config %s --accept", m.Ref(), what, m.Ref())
}

// ForgetSession lets the next session bring a new SSH key.
func ForgetSession(keys, id string) error {
	if !machineID.MatchString(id) {
		return errors.New("невалидна машина")
	}
	unlock, err := lockSessionHosts(keys)
	if err != nil {
		return err
	}
	defer unlock()
	if err := os.Remove(SessionHosts(keys, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
