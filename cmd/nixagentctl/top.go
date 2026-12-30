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

// top shows the busiest processes of a machine for up to a minute.
func (a app) top(name string, once bool) error {
	key, err := a.key("operator")
	if err != nil {
		return err
	}
	m, err := a.store.Find(name)
	if err != nil {
		return err
	}
	st, err := a.store.Status(m.ID)
	if err != nil {
		return err
	}
	switch {
	case !hub.Online(st, time.Now()):
		return fmt.Errorf("%s не е на линия", m.Name)
	case !slices.Contains(st.Report.Capabilities, proto.ActionProcesses):
		return fmt.Errorf("агентът на %s е по-стар и не показва процеси, първо го обновете", m.Name)
	}
	seq, err := a.store.AddOrder(name, proto.ActionProcesses, 0, "", time.Minute, key)
	if err != nil {
		return err
	}
	// Also after Ctrl+C, so that the machine does not work for nobody.
	defer a.store.StopProcesses(m.ID, seq)
	fi, err := os.Stdout.Stat()
	live := !once && err == nil && fi.Mode()&os.ModeCharDevice != 0
	fmt.Fprintf(os.Stderr, "Чакам %s…\n", m.Name)
	var shown time.Time
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); {
		if v, ok := a.store.Processes(m.ID, seq); ok && v.Seen.After(shown) {
			shown = v.Seen
			if live {
				fmt.Print("\x1b[H\x1b[2J")
			}
			printProcesses(os.Stdout, m.Name, v.Sample)
			if !live {
				return nil
			}
			fmt.Println("\nСпира сам след минута. Изход с Ctrl+C.")
		}
		if r, err := a.store.Result(m.ID, seq); err == nil {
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

func clip(s string, n int) string {
	r := []rune(strings.TrimSpace(monitor.Printable(s)))
	return string(r[:min(n, len(r))])
}
