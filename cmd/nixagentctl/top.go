package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// watch shows the processes or the connections of a machine for up to a minute.
func (a app) watch(name, action string, once bool) (err error) {
	key, err := a.key("operator")
	if err != nil {
		return err
	}
	view, err := a.store.View(name)
	if err != nil {
		return err
	}
	m, st := view.Machine, view.Status
	switch {
	case !view.Online:
		return fmt.Errorf("%s не е на линия", m.Name)
	case action == proto.ActionConnections && !slices.Contains(st.Report.Capabilities, action):
		return fmt.Errorf("%s не показва връзките си, нужни са агент 0.1.0-beta.2 и services.nixagent.connections = true в нейната конфигурация", m.Name)
	case !slices.Contains(st.Report.Capabilities, action):
		return fmt.Errorf("агентът на %s е по-стар и не показва процеси, първо го обновете", m.Name)
	}
	seq, err := a.store.AddOrder(m.ID, action, 0, "", time.Minute, key)
	if err != nil {
		return err
	}
	// Also after Ctrl+C, so that the machine does not work for nobody.
	defer func() {
		if stop := a.store.StopProcesses(m.ID, seq); stop != nil {
			err = errors.Join(err, fmt.Errorf("машината не е спряна, спира сама след минута: %w", stop))
		}
	}()
	fi, err := os.Stdout.Stat()
	live := !once && err == nil && fi.Mode()&os.ModeCharDevice != 0
	fmt.Fprintf(os.Stderr, "Чакам %s…\n", m.Name)
	var shown time.Time
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); {
		v, err := a.store.Sample(m.ID, seq)
		if err != nil {
			return err
		}
		if v != nil && v.Seen.After(shown) {
			shown = v.Seen
			if live {
				fmt.Print("\x1b[H\x1b[2J")
			}
			if action == proto.ActionConnections {
				printConnections(os.Stdout, m.Name, v.Sample)
			} else {
				printProcesses(os.Stdout, m.Name, v.Sample)
			}
			if !live {
				return nil
			}
			fmt.Println("\nСпира сам след минута. Изход с Ctrl+C.")
		}
		if r, err := a.store.Result(m.ID, seq); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		} else if err == nil {
			if r.Status != proto.StatusOK {
				return errors.New(r.Message)
			}
			if shown.IsZero() {
				return errors.New("показването спря преди първата проба, опитайте пак")
			}
			return nil
		}
		select {
		case <-a.ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
	if shown.IsZero() {
		return errors.New("машината не отговори навреме")
	}
	return nil
}

// printProcesses cleans every text again, because the machine may be compromised.
func printProcesses(w io.Writer, name string, s proto.ProcessSample) {
	fmt.Fprintf(w, "%s  %s  процеси %d  товар %.2f  свободна памет %s от %s\n\n", name, s.Time.Local().Format("15:04:05"),
		s.Total, s.Load1, hub.Bytes(s.MemAvailable), hub.Bytes(s.MemTotal))
	fmt.Fprintf(w, "%7s  %-14s %-2s %6s %9s  %s\n", "PID", "ПОТРЕБИТЕЛ", "С", "CPU %", "ПАМЕТ", "ИМЕ")
	for _, p := range s.Processes {
		fmt.Fprintf(w, "%7d  %-14s %-2s %6.1f %9s  %s\n", p.PID, clip(p.User, 14), clip(p.State, 1), p.CPU, hub.Bytes(p.Memory), clip(p.Name, 40))
	}
}

func printConnections(w io.Writer, name string, s proto.ProcessSample) {
	if s.Partial {
		fmt.Fprintln(w, "Машината има повече връзки, отколкото се четат наведнъж. Списъкът и скоростите са непълни.")
	}
	speed := func(v float64) string { return hub.Amount(uint64(max(0, v))) + "/s" }
	fmt.Fprintf(w, "%s  %s  TCP връзки навън и отвън %d\n\n", name, s.Time.Local().Format("15:04:05"), s.Total)
	fmt.Fprintf(w, "%-16s %12s %12s %10s %10s\n", "ИНТЕРФЕЙС", "ПОЛУЧАВА", "ИЗПРАЩА", "ПОЛУЧЕНИ", "ИЗПРАТЕНИ")
	for _, i := range s.Interfaces {
		fmt.Fprintf(w, "%-16s %12s %12s %10s %10s\n", clip(i.Name, 16), speed(i.RxRate), speed(i.TxRate), hub.Amount(i.Rx), hub.Amount(i.Tx))
	}
	fmt.Fprintf(w, "\n%-7s %-39s %5s %4s %12s %12s %10s %10s  %s\n", "ПОСОКА", "ОТСРЕЩНА СТРАНА", "ПОРТ", "БРОЙ", "ПОЛУЧАВА", "ИЗПРАЩА", "ПОЛУЧЕНИ", "ИЗПРАТЕНИ", "УСЛУГА")
	for _, c := range s.Connections {
		way, service := "навън", clip(c.Service, 48)
		if c.In {
			way = "отвън"
		}
		if service == "" {
			service = "потребител " + clip(c.User, 20)
		}
		fmt.Fprintf(w, "%-7s %-39s %5d %4d %12s %12s %10s %10s  %s\n", way, clip(c.Remote, 39), c.Port, c.Count, speed(c.RxRate), speed(c.TxRate), hub.Amount(c.Rx), hub.Amount(c.Tx), service)
	}
	fmt.Fprintln(w, "\nБайтовете са от отварянето на връзките. UDP, например QUIC и WireGuard, се вижда само в общите числа по интерфейси.")
}

func clip(s string, n int) string {
	r := []rune(strings.TrimSpace(monitor.Printable(s)))
	return string(r[:min(n, len(r))])
}
