package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
)

func relayCommand(where place, keys string, args []string) error {
	usage := errors.New("използвайте relay list [--json], add ИМЕ --peers АДРЕСИ [--note БЕЛЕЖКА] [--machine ИМЕ], remove ИМЕ [--force] или install --as nixos|linux|docker|nix [--host АДРЕС] [--network ДРУГА-МРЕЖА]...")
	if len(args) == 0 {
		return usage
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	where.flags(fs)
	fs.StringVar(&keys, "keys", keys, "директория с ключовете на администратора")
	var name, peers, note, format, host, machine string
	var force, asJSON bool
	var others []string
	switch action {
	case "list":
		fs.BoolVar(&asJSON, "json", false, "изход като JSON")
	case "add", "remove":
		if len(args) < 1 {
			return usage
		}
		name, args = args[0], args[1:]
		if action == "add" {
			fs.StringVar(&peers, "peers", "", "адреси за среща")
			fs.StringVar(&machine, "machine", "", "машина, която отчита трафика")
			fs.StringVar(&note, "note", "", "бележка")
		} else {
			fs.BoolVar(&force, "force", false, "премахва и последния сървър")
		}
	case "install":
		fs.StringVar(&format, "as", "", "начин на инсталиране")
		fs.StringVar(&host, "host", "relay.example.com", "публичен адрес")
		fs.Func("network", "още една мрежа, която може да ползва сървъра", func(v string) error { others = append(others, v); return nil })
	default:
		return usage
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || where.dir == "" {
		return usage
	}
	if err := where.choose(fs); err != nil {
		return err
	}
	if action == "install" && format == "" {
		_, err := fmt.Print(relayChoice)
		return err
	}
	_, registry, done, err := where.open()
	if err != nil {
		return err
	}
	defer done()
	s := hub.Remember(registry, keys)
	switch action {
	case "list":
		list, err := s.Relays()
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(list)
		}
		return printRelays(os.Stdout, list)
	case "install":
		n, err := s.Meeting()
		if err != nil {
			return err
		}
		if n == nil {
			return errors.New("първо създайте служебната мрежа с nixagentctl network --peers tcp://relay.example.com:44556")
		}
		list, err := s.Relays()
		if err != nil {
			return err
		}
		used := map[string]bool{}
		for _, r := range list {
			used[r.Name] = true
		}
		id := 1
		for used[fmt.Sprintf("relay%d", id)] {
			id++
		}
		script, err := relayInstall(format, append([]string{n.Name}, others...), host, id)
		if err != nil {
			return err
		}
		_, err = fmt.Print(script)
		return err
	case "add":
		if err := s.AddRelayForMachine(name, strings.Split(peers, ","), note, machine); err != nil {
			return err
		}
	case "remove":
		if err := s.RemoveRelay(name, force); err != nil {
			return err
		}
	}
	fmt.Println("За да научат машините промяната, изпълнете nixagentctl notice.")
	return nil
}

func printRelays(out io.Writer, list []hub.Relay) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(out, "Няма сървъри за среща.")
		return err
	}
	stamp := func(v time.Time) string {
		if v.IsZero() {
			return "–"
		}
		return v.Local().Format("2006-01-02 15:04")
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ИМЕ\tАДРЕС\tПРОБА\tПРОВЕРЕН\tОТ\tПОСЛЕДЕН УСПЕХ\tEASYTIER\tМАШИНА\tБЕЛЕЖКА")
	for _, r := range list {
		name := r.Name
		if name == "" {
			name = "без име"
		}
		for _, a := range r.Addresses {
			v, ok := r.Status[a]
			result, active := "–", "–"
			if v.Stale {
				result = "остаряла проба"
			} else if ok {
				active = "не"
				if v.ConnectionsIncomplete {
					active = "неизвестно"
				}
				if v.Connected {
					active = "да"
				}
				result = v.LastError
				if result == "" {
					result = fmt.Sprintf("%d ms", v.LatencyMS)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, a, result, stamp(v.Checked), stamp(v.Since), stamp(v.LastSuccess), active, r.MachineID, r.Note)
		}
	}
	return w.Flush()
}
