package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/agent"
	"github.com/cheirekov/nixagent/internal/proto"
)

const usage = `nixagent <команда> [настройки]

  run            работи като услуга
  enroll         регистрира машината, поканата се чете от стандартния вход или --token-file
  join           чака одобрение с общ код за присъединяване, после се регистрира сама
  trust          приема ново подписано доверие от стандартния вход
  version
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		log.Fatal("nixagent: ", err)
	}
}

func command(name string, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	kind, dir := proto.KindHome, ""
	if _, err := os.Stat("/run/current-system/nixos-version"); err == nil && os.Geteuid() == 0 {
		kind = proto.KindNixOS
	}
	if os.Geteuid() == 0 {
		dir = "/var/lib/nixagent"
	} else {
		dir = os.Getenv("XDG_STATE_HOME")
		if dir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			dir = filepath.Join(home, ".local/state")
		}
		dir = filepath.Join(dir, "nixagent")
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	a := &agent.Agent{}
	notices := fs.String("notices", "", "източници на известия, разделени със запетая")
	fs.StringVar(&a.MonitorSocket, "monitor-socket", "", "локален сокет на монитора")
	fs.StringVar(&a.ExecutorSocket, "executor-socket", "", "локален сокет на изпълнителя")
	fs.StringVar(&a.ExecutorDir, "executor-dir", "", "директория на изпълнителя")
	fs.StringVar(&a.AgentDir, "agent-dir", "/var/lib/nixagent", "директория на агента, чете я изпълнителят")
	fs.BoolVar(&a.Resume, "resume", false, "довършва прекъсната регистрация")
	fs.StringVar(&a.HardwareID, "hardware", "", "отпечатък на хардуера")
	fs.StringVar(&a.Network, "network", "", "име на служебната мрежа")
	fs.StringVar(&a.PeersFile, "peers-file", "", "файл с допълнителните адреси за среща")
	fs.BoolVar(&a.Inventory, "inventory", true, "изпраща опис на машината при промяна")
	fs.BoolVar(&a.Connections, "connections", false, "позволява на администратора да вижда връзките при поискване")
	fs.StringVar(&a.SessionSocket, "session-socket", "", "локален сокет на сервизния sshd, празно забранява сесиите")
	fs.StringVar(&a.SessionHostKey, "session-host-key", "", "публичният SSH ключ на сервизния sshd")
	fs.DurationVar(&a.SessionMax, "session-max", 30*time.Minute, "най-дълга сервизна сесия")
	fs.Func("peers", "адреси за среща, разделени със запетая", func(value string) error {
		for _, peer := range strings.Split(value, ",") {
			if !proto.ValidPeer(peer) {
				return errors.New("невалиден адрес за среща")
			}
			a.Peers = append(a.Peers, peer)
		}
		return nil
	})
	fs.StringVar(&a.Dir, "dir", dir, "директория за състоянието")
	fs.StringVar(&a.Kind, "kind", kind, "nixos или home-manager")
	fs.StringVar(&a.SourceFile, "source", "/etc/nixagent/source.json", "описание на конфигурацията")
	fs.DurationVar(&a.Interval, "interval", 30*time.Second, "на колко време се праща състоянието")
	confirm := fs.String("confirm", "hub", "hub или local")
	fs.StringVar(&a.Mode, "mode", agent.ModeReport, "report, stage или apply")
	timeout := fs.Duration("confirm-timeout", 4*time.Minute, "срок за потвърждаване на обновяване")
	accessDir := fs.String("access-dir", "", "директория на root с достъпа до служебната мрежа")
	networkUnit := fs.String("network-unit", "", "услуга, която се рестартира при нов достъп")
	tokenFile := fs.String("token-file", "", "файл с поканата")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a.ConfirmLocal = *confirm == "local"
	if a.Kind != proto.KindNixOS && a.Kind != proto.KindHome {
		return fmt.Errorf("непознат вид %q", a.Kind)
	}
	if a.Mode != agent.ModeReport && a.Mode != agent.ModeStage && a.Mode != agent.ModeApply {
		return fmt.Errorf("непознат режим %q", a.Mode)
	}
	if a.Interval < 5*time.Second || a.Interval > 50*time.Second {
		return errors.New("--interval трябва да е между 5 и 50 секунди")
	}
	input := func() ([]byte, error) {
		if *tokenFile != "" {
			return os.ReadFile(*tokenFile)
		}
		return io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	}
	switch name {
	case "run":
		if *notices != "" {
			a.Notices = noticeSources(*notices)
		}
		return a.Run(ctx)
	case "apply-worker":
		// Finishing safely matters more than a quick stop.
		return a.ApplyWorker(context.WithoutCancel(ctx), *timeout)
	case "executor":
		// systemd passes the connected socket. The module starts this only for mode apply.
		a.Mode, a.Kind = agent.ModeApply, proto.KindNixOS
		return a.ServeExecutor(ctx, os.Stdin, os.Stdout)
	case "recover":
		a.Mode, a.Kind = agent.ModeApply, proto.KindNixOS
		return a.Recover(ctx)
	case "enroll":
		data, err := input()
		if err != nil {
			return err
		}
		invite, err := proto.ParseInvite(string(data))
		if err != nil {
			return err
		}
		if u := agentUser(a.Kind); u != nil {
			return enrollAsRoot(ctx, a, invite, u)
		}
		if err := a.Enroll(ctx, invite); err != nil {
			return err
		}
		fmt.Printf("Регистрирано като %s (%s)\n", invite.Name, invite.Machine)
		return nil
	case "join", "join-wait":
		data, err := input()
		if err != nil {
			return err
		}
		code, err := proto.ParseJoinCode(string(data))
		if err != nil {
			return err
		}
		if name == "join-wait" {
			res, err := a.Join(ctx, code)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(res)
		}
		if u := agentUser(a.Kind); u != nil {
			return joinAsRoot(ctx, a, code, u, *accessDir, *networkUnit)
		}
		if _, err := os.Stat(filepath.Join(a.Dir, "state.json")); err == nil {
			return errors.New("машината вече е регистрирана")
		}
		if err := sayCheck(a); err != nil {
			return err
		}
		res, err := a.Join(ctx, code)
		if err != nil {
			return err
		}
		invite, err := proto.ParseInvite(res.Invite)
		if err != nil {
			return err
		}
		if err := a.Enroll(ctx, invite); err != nil {
			return err
		}
		fmt.Printf("Регистрирано като %s (%s)\n", invite.Name, invite.Machine)
		return nil
	case "join-check":
		return sayCheck(a)
	case "trust":
		data, err := input()
		if err != nil {
			return err
		}
		if u := agentUser(a.Kind); u != nil {
			return trustAsRoot(ctx, a, data, u)
		}
		var env proto.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			return err
		}
		if err := a.Load(); err != nil {
			return err
		}
		if err := a.OfferTrust(env); err != nil {
			return err
		}
		fmt.Println("Доверието е проверено, агентът ще го приеме до минута.")
		return nil
	case "version":
		fmt.Println(agent.AgentVersion)
		return nil
	}
	return fmt.Errorf("непозната команда %q", name)
}

func noticeSources(raw string) []string {
	sources := strings.SplitN(raw, ",", 9)
	if len(sources) > 8 {
		log.Print("посочени са повече от осем източника на известия, използвам първите осем")
		sources = sources[:8]
	}
	var out []string
	for i, source := range sources {
		if !proto.ValidSource(source) {
			log.Printf("пропускам невалиден източник на известия на позиция %d", i+1)
			continue
		}
		out = append(out, source)
	}
	return out
}
