package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
)

// place is where the registry is: a directory here or a process behind SSH.
type place struct{ dir, hub string }

func (p *place) flags(fs *flag.FlagSet) {
	fs.StringVar(&p.dir, "dir", p.dir, "директория на управлението")
	fs.StringVar(&p.hub, "hub", p.hub, "отдалечен регистър, например ssh://nixagent-hub@hub.example.com")
}

// choose settles which of the two applies after the flags are read. A flag wins
// over the environment, and both flags together are a mistake.
func (p *place) choose(fs *flag.FlagSet) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["dir"] && given["hub"] {
		return errors.New("посочете само едно от --dir и --hub")
	}
	if given["dir"] {
		p.hub = ""
	}
	return nil
}

// local refuses commands that work only beside the registry itself.
func (p place) local(cmd string) error {
	if p.hub != "" {
		return fmt.Errorf("%s работи само на машината с регистъра, с --dir", cmd)
	}
	return nil
}

var (
	sshUser = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")
	sshHost = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
)

// sshCommand allows only a user, a host and a port. Keys, jumps and the rest
// come from the administrator's own SSH configuration.
func sshCommand(address string) ([]string, error) {
	bad := errors.New("отдалеченият регистър се посочва като ssh://nixagent-hub@hub.example.com или с порт :112 накрая")
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "ssh" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, bad
	}
	args := []string{"ssh", "-T", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}
	if u.User != nil {
		if _, secret := u.User.Password(); secret || !sshUser.MatchString(u.User.Username()) {
			return nil, bad
		}
		args = append(args, "-l", u.User.Username())
	}
	if p := u.Port(); p != "" {
		args = append(args, "-p", p)
	}
	host := u.Hostname()
	if !sshHost.MatchString(host) && net.ParseIP(host) == nil {
		return nil, bad
	}
	return append(args, "--", host, "nixagentctl", "registry"), nil
}

// open also returns the context of the command. It is made after ssh starts,
// because ssh has to survive Ctrl+C until the command has told the machine to stop.
func (p place) open() (context.Context, hub.Registry, func(), error) {
	interruptible := func() (context.Context, func()) {
		return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
	if p.hub == "" {
		ctx, stop := interruptible()
		return ctx, hub.Store{Dir: p.dir}, stop, nil
	}
	args, err := sshCommand(p.hub)
	if err != nil {
		return nil, nil, nil, err
	}
	signal.Ignore(os.Interrupt)
	r, err := hub.StartRemote(exec.Command(args[0], args[1:]...), os.Stderr)
	ctx, stop := interruptible()
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	end := func() {
		r.Close()
		stop()
	}
	if err := r.Open(ctx); err != nil {
		end()
		return nil, nil, nil, err
	}
	if r.Skew.Abs() > 30*time.Second {
		fmt.Fprintf(os.Stderr, "Часовникът на регистъра е с %s по-различен от вашия. Кратките поръчки може да изтекат, преди да стигнат.\n", r.Skew.Abs().Round(time.Second))
	}
	return ctx, r, end, nil
}
