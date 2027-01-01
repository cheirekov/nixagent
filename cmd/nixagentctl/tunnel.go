package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

const sessionLength = 30 * time.Minute

// tunnel is the ProxyCommand of ssh. Its output belongs to ssh, so everything
// for the person goes to the error output.
func (a app) tunnel(name string, valid time.Duration, in io.ReadCloser, out io.WriteCloser) error {
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return fmt.Errorf("tunnel се пуска от ssh, настройките за него дава nixagentctl ssh-config %s", name)
		}
	}
	view, err := a.store.View(name)
	if err != nil {
		return err
	}
	m := view.Machine
	switch {
	case len(m.Key) == 0:
		return fmt.Errorf("%s не е регистрирана", m.Ref())
	case !view.Online:
		return fmt.Errorf("%s не е на линия", m.Ref())
	case !slices.Contains(view.Status.Report.Capabilities, proto.ActionSession):
		return fmt.Errorf("%s не приема сервизни сесии, нужни са нов агент и services.nixagent.session.enable = true в нейната конфигурация", m.Ref())
	}
	key, err := a.key("operator")
	if err != nil {
		return err
	}
	conn, order, err := a.store.OpenSession(a.ctx, m, valid, key)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Before this line is checked ssh gets nothing.
	late := time.AfterFunc(20*time.Second, func() { conn.Close() })
	lines := bufio.NewReader(conn)
	line, err := stream.Line(lines, proto.SessionHelloLimit)
	if !late.Stop() || err != nil {
		return errors.New("машината прекъсна, преди да покаже SSH ключа си")
	}
	host, err := proto.OpenSession(m.Key, m.ID, order, line)
	if err != nil {
		return fmt.Errorf("SSH ключът на %s не е потвърден от нея, връзката спира: %w", m.Ref(), err)
	}
	fresh, err := hub.PinSession(a.keys, m, host)
	if err != nil {
		return err
	}
	if fresh {
		fmt.Fprintf(os.Stderr, "Първа сесия с %s, запомням сервизния ѝ SSH ключ:\n%s\n", m.Ref(), host)
	}
	release()
	stream.Join(a.ctx, standard{in, out}, buffered{lines, conn})
	return nil
}

// release lets go of the error output. A shared ssh connection stays behind for
// minutes, and whoever reads the messages of ssh to their end would wait for it.
func release() {
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		_ = syscall.Dup3(int(null.Fd()), int(os.Stderr.Fd()), 0)
		null.Close()
	}
}

// standard is the input and the output of this process as one connection.
type standard struct {
	io.ReadCloser
	out io.WriteCloser
}

func (s standard) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s standard) CloseWrite() error           { return s.out.Close() }
func (s standard) Close() error                { return errors.Join(s.ReadCloser.Close(), s.out.Close()) }

// buffered keeps what was read together with the first line.
type buffered struct {
	lines *bufio.Reader
	io.ReadWriteCloser
}

func (b buffered) Read(p []byte) (int, error) { return b.lines.Read(p) }
func (b buffered) CloseWrite() error {
	if c, ok := b.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}

var plainWord = regexp.MustCompile("^[A-Za-z0-9@_+=:,./-]+$")

// word quotes an argument for the shell that runs ProxyCommand, where ssh also
// gives a meaning to the percent sign.
func word(s string) string {
	if !plainWord.MatchString(s) {
		s = "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
	}
	return strings.ReplaceAll(s, "%", "%%")
}

// sshConfig prints what ssh needs. The two names differ in one more thing: a
// shared connection would let any process here make repairs after the hardware key
// is pulled out.
func (a app) sshConfig(name string, given []string, accept bool, out io.Writer) error {
	m, err := a.store.Find(name)
	if err != nil {
		return err
	}
	if accept {
		if err := hub.ForgetSession(a.keys, m.ID); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Следващата сесия с %s ще запомни новия ѝ SSH ключ.\n", m.Ref())
		return nil
	}
	hosts, err := filepath.Abs(hub.SessionHosts(a.keys, m.ID))
	if err != nil {
		return err
	}
	if strings.ContainsAny(hosts, "\"\n") {
		return errors.New("пътят до ключовете не може да се запише в настройките на ssh")
	}
	command := []string{"nixagentctl", "tunnel", m.Ref()}
	for _, g := range given {
		command = append(command, word(g))
	}
	alias := strings.ReplaceAll(m.Ref(), "/", "-")
	fmt.Fprintf(out, `# %[1]s, за ~/.ssh/config. Добавете IdentityFile за всеки от двата записа.
Host %[2]s
  User nixagent-view
  ControlMaster auto
  ControlPath ~/.ssh/nixagent-%%C
  ControlPersist 5m

Host %[2]s-repair
  User nixagent-repair
  ControlMaster no
  ControlPath none

Host %[2]s %[2]s-repair
  ProxyCommand %[3]s
  HostKeyAlias %[4]s
  UserKnownHostsFile "%[5]s"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  HostKeyAlgorithms ssh-ed25519
  UpdateHostKeys no
  IdentitiesOnly yes
  PreferredAuthentications publickey
  ForwardAgent no
  ForwardX11 no
  ServerAliveInterval 30
`, m.Ref(), alias, strings.Join(command, " "), hub.SessionHost(m.ID), strings.ReplaceAll(hosts, "%", "%%"))
	return nil
}
