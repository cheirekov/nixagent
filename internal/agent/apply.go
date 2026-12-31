package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
)

const (
	applyUnit = "nixagent-apply.service"
	agentUnit = "nixagent.service"
)

// Variables only so that tests can use a scratch directory.
var (
	systemProfile = "/nix/var/nix/profiles/system"
	currentLink   = "/run/current-system"
	// Shared with tools that activate a system on the machine itself.
	activationLock = "/run/nixagent-activation.lock"
)

// Phases of an update. The boot default changes only in phaseCommit, so a power
// cut before it starts the previous system.
const (
	phaseNew      = "new"
	phaseTest     = "test"
	phaseCommit   = "commit"
	phaseRollback = "rollback"
	phaseDone     = "done"
)

type journal struct {
	Seq        uint64    `json:"seq"`
	Phase      string    `json:"phase"`
	Base       string    `json:"base"`
	New        string    `json:"new"`
	Old        string    `json:"old"`
	OldProfile string    `json:"old_profile"`
	BootID     string    `json:"boot_id"`
	Failed     []string  `json:"failed"`
	Route      bool      `json:"route"`
	Switched   time.Time `json:"switched"`
	Reason     string    `json:"reason"`
	OK         bool      `json:"ok"`
	// BootTouched is written before the boot default may change. From then on a
	// rollback always restores it, whatever the profile link says.
	BootTouched bool `json:"boot_touched"`
	// Broken marks a rollback that did not finish. It blocks further updates
	// until somebody restarts the machine or activates another system.
	Broken bool   `json:"broken"`
	Left   string `json:"left"`
}

// pulse is written while an update waits for proof that the new agent works.
type pulse struct {
	Started time.Time `json:"started"`
	Alive   time.Time `json:"alive"`
	// Contact is the start of the newest successful request, so an answer to a
	// question asked before the switch proves nothing.
	Contact time.Time `json:"contact"`
}

func (a *Agent) unfinished() bool {
	j, err := readJournal(a.journalPath())
	return err == nil && j.Phase != "" && j.Phase != phaseDone
}

// journalPath is written only by the executor. The agent reads it.
func (a *Agent) journalPath() string {
	if a.ExecutorDir != "" {
		return filepath.Join(a.ExecutorDir, "apply.json")
	}
	return a.path("apply.json")
}

func (a *Agent) pulse(ctx context.Context) {
	for sleep(ctx, 3*time.Second) {
		if !a.unfinished() {
			continue
		}
		a.mu.Lock()
		p := pulse{Started: a.started, Alive: time.Now(), Contact: a.contact}
		a.mu.Unlock()
		if err := files.WriteJSON(a.path("pulse.json"), p); err != nil {
			log.Printf("пулсът не е записан: %v", err)
		}
	}
}

// recoverApply continues an update that had begun to change the system.
func (a *Agent) recoverApply(ctx context.Context) error {
	j, err := readJournal(a.journalPath())
	if err != nil || !j.interrupted() || running() {
		return err
	}
	reply, err := a.request(ctx, nil)
	if err == nil && reply.Error != "" {
		err = errors.New(reply.Error)
	}
	return err
}

// apply asks the executor for the switch and waits for its journal. The new
// system restarts the agent, and the update outlives that restart.
func (a *Agent) apply(ctx context.Context, q queued) (string, error) {
	j, err := readJournal(a.journalPath())
	if err != nil {
		return "", err
	}
	if j.Seq != q.Order.Seq {
		// Checked before the download and again by the executor.
		if err := checkBase(q.Order.Base); err != nil {
			return "", err
		}
		r, err := a.recheck(q.Task)
		if err != nil {
			return "", err
		}
		if err := a.stage(ctx, r); err != nil {
			return "", err
		}
	}
	return a.handOver(ctx, q)
}

func (a *Agent) handOver(ctx context.Context, q queued) (string, error) {
	lost := 0
	for {
		// Finished between the two reads, or needs a (re)start.
		active := running()
		j, err := readJournal(a.journalPath())
		if err != nil {
			return "", err
		}
		if j.Seq == q.Order.Seq && j.Phase == phaseDone {
			if j.OK {
				return j.Reason, nil
			}
			return "", errors.New(j.Reason)
		}
		if !active {
			// The download may have taken hours, and so may a busy executor.
			if j.Seq != q.Order.Seq {
				if _, err := a.recheck(q.Task); err != nil {
					return "", err
				}
			}
			reply, err := a.request(ctx, &q.Task)
			switch {
			case ctx.Err() != nil:
				return "", ctx.Err()
			case err != nil:
				// The socket may be restarting together with the system.
				if lost++; lost >= 30 {
					return "", fmt.Errorf("изпълнителят не отговаря: %w", err)
				}
			case reply.Error != "":
				return "", errors.New(reply.Error)
			default:
				lost = 0
			}
		}
		if !sleep(ctx, 2*time.Second) {
			return "", ctx.Err()
		}
	}
}

// checkBase protects a change made on the machine itself, for example by
// nixos-rebuild or by a maintenance tool. Whoever changed it decides what is next.
func checkBase(base string) error {
	current, profile := resolve(currentLink), resolve(systemProfile)
	switch {
	case current == "" || profile == "":
		return errors.New("не е намерена текущата система, затова нищо не е променено")
	case current != base:
		return errors.New("системата е сменена на място след поръчката, нищо не е променено")
	case profile != current:
		return errors.New("на машината чака друга система за следващия рестарт, нищо не е променено")
	}
	return nil
}

func unitActive(unit string) bool {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	switch strings.TrimSpace(string(out)) {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

func (a *Agent) startWorker() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"--unit=" + applyUnit, "--collect", "--quiet", "--service-type=exec",
		"--property=Restart=on-failure", "--property=RestartSec=10",
		"--property=StartLimitIntervalSec=1h", "--property=StartLimitBurst=60",
		"--setenv=PATH=" + os.Getenv("PATH"), self, "apply-worker", "--dir", a.Dir, "--agent-dir", a.AgentDir}
	if a.ConfirmLocal {
		args = append(args, "--confirm=local")
	}
	if out, err := exec.Command("systemd-run", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("обновяването не може да стартира: %w: %s", err, tail(string(out)))
	}
	return nil
}

// ApplyWorker runs one update to a definite end. It may be started again after
// an interruption and continues from the recorded phase.
func (a *Agent) ApplyWorker(ctx context.Context, timeout time.Duration) error {
	unlock, err := files.Lock(a.path("apply.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	release, err := files.Lock(activationLock)
	if err != nil {
		return err
	}
	defer release()
	file := a.path("apply.json")
	var j journal
	if err := files.ReadJSON(file, &j); err != nil {
		return err
	}
	enter := func(phase string) error {
		log.Printf("обновяване %d: %s", j.Seq, phase)
		j.Phase = phase
		return files.WriteMode(file, encode(j), 0o640)
	}
	finish := func(ok bool, reason string) error {
		j.OK, j.Reason = ok, reason
		// The machine is already in its final state. Starting over because of a
		// full disk would only activate the same system again.
		for {
			err := enter(phaseDone)
			if err == nil {
				return nil
			}
			release()
			log.Printf("резултатът не е записан, ще опитам пак: %v", err)
			if !sleep(ctx, 10*time.Second) {
				return err
			}
		}
	}
	rollback := func(reason string) error {
		j.Reason = reason
		// A full disk must not keep an unproven system. The phase already on disk
		// leads back here after an interruption.
		if err := enter(phaseRollback); err != nil {
			log.Printf("дневникът не е записан, връщането продължава: %v", err)
		}
		return a.rollback(ctx, &j, finish)
	}

	switch j.Phase {
	case phaseDone:
		return nil
	case phaseRollback:
		return a.rollback(ctx, &j, finish)
	case phaseTest:
		if j.BootID != bootID() && resolve(currentLink) == j.Old {
			return finish(false, "машината се рестартира по време на обновяването и зареди предишната система")
		}
		return rollback("обновяването беше прекъснато")
	case phaseCommit:
		if resolve(currentLink) != j.New {
			return rollback("обновяването беше прекъснато преди да стане постоянно")
		}
		return a.commit(ctx, &j, rollback, finish)
	}

	j.Old, j.OldProfile, j.BootID = resolve(currentLink), resolve(systemProfile), bootID()
	if j.Old == "" || j.OldProfile == "" {
		return finish(false, "не е намерена текущата система, затова нищо не е променено")
	}
	if j.Old == j.New && j.OldProfile == j.New {
		return finish(true, "тази система вече е активна")
	}
	if err := checkBase(j.Base); err != nil {
		return finish(false, err.Error())
	}
	for name, target := range map[string]string{"previous": j.Old, "previous-profile": j.OldProfile} {
		if out, err := run(ctx, "nix-store", "--realise", target, "--add-root", a.path("gcroots/"+name)); err != nil {
			return finish(false, "предишната система не може да се запази: "+tail(out))
		}
	}
	if j.Failed, err = monitor.FailedUnits(ctx, false); err != nil {
		return finish(false, "състоянието на услугите не може да се прочете, затова нищо не е променено")
	}
	j.Route = defaultRoute()
	if err := enter(phaseTest); err != nil {
		return finish(false, "дневникът не може да се запише, затова нищо не е променено")
	}
	// The preparation took time and not every tool knows the lock.
	if err := checkBase(j.Base); err != nil {
		return finish(false, err.Error())
	}
	if out, err := activate(ctx, j.New, "test"); err != nil {
		return rollback(fmt.Sprintf("новата система не се активира (%v): %s", err, tail(out)))
	}
	j.Switched = time.Now()
	if err := files.WriteMode(file, encode(j), 0o640); err != nil {
		return rollback("дневникът не може да се запише")
	}
	// An unchanged unit is not restarted by the switch. Only a process started
	// now shows that the agent of the new system works.
	if out, err := run(ctx, "systemctl", "restart", "--no-block", agentUnit); err != nil {
		return rollback("агентът не работи в новата система: " + tail(out))
	}
	if reason := a.confirm(ctx, j, timeout); reason != "" {
		return rollback(reason)
	}
	if resolve(systemProfile) != j.OldProfile {
		return rollback("на машината е избрана друга система за следващия рестарт")
	}
	j.BootTouched = true
	if err := enter(phaseCommit); err != nil {
		return rollback("дневникът не може да се запише")
	}
	return a.commit(ctx, &j, rollback, finish)
}

func (a *Agent) commit(ctx context.Context, j *journal, rollback func(string) error, finish func(bool, string) error) error {
	if p := resolve(systemProfile); resolve(currentLink) != j.New || p != j.OldProfile && p != j.New {
		return rollback("системата беше сменена на място")
	}
	if out, err := run(ctx, "nix-env", "--profile", systemProfile, "--set", j.New); err != nil {
		return rollback("профилът на системата не може да се смени: " + tail(out))
	}
	if out, err := activate(ctx, j.New, "boot"); err != nil {
		return rollback("зареждащата програма не може да се обнови: " + tail(out))
	}
	message := "приложено и потвърдено"
	if rebootNeeded() {
		message += ", нужен е рестарт за новото ядро"
	}
	return finish(true, message)
}

func (a *Agent) rollback(ctx context.Context, j *journal, finish func(bool, string) error) error {
	// A system that is neither the old nor the new one was chosen on the machine
	// itself during the update. It stays.
	current, profile := resolve(currentLink), resolve(systemProfile)
	if current != j.Old && current != j.New {
		return finish(false, "системата беше сменена на място по време на обновяването, оставена е както е")
	}
	problems := []string{}
	if j.BootTouched && (profile == j.New || profile == j.OldProfile) {
		if out, err := run(ctx, "nix-env", "--profile", systemProfile, "--set", j.OldProfile); err != nil {
			problems = append(problems, "профил: "+tail(out))
		}
		if out, err := activate(ctx, j.OldProfile, "boot"); err != nil {
			problems = append(problems, "зареждане: "+tail(out))
		}
	}
	if out, err := activate(ctx, j.Old, "test"); err != nil {
		problems = append(problems, "активиране: "+tail(out))
	}
	if len(problems) > 0 {
		j.Broken, j.Left, j.BootID = true, resolve(currentLink), bootID()
		return finish(false, j.Reason+". Връщането е непълно, нужна е проверка на място: "+strings.Join(problems, " | "))
	}
	return finish(false, j.Reason+". Върната е предишната система")
}

// confirm returns the reason to go back, or nothing when the update is healthy.
func (a *Agent) confirm(ctx context.Context, j journal, timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	reason := "новата система не беше потвърдена"
	good := 0
	var counted time.Time
	for time.Now().Before(deadline) {
		if !sleep(ctx, checkPause) {
			return "обновяването беше спряно"
		}
		if resolve(currentLink) != j.New {
			return "активната система се смени по време на проверката"
		}
		problem := a.problem(ctx, j)
		if problem != "" {
			reason, good = problem, 0
			continue
		}
		// A few steady checks catch services that start and then fail. Each needs
		// a newer sign of life, so an agent that died in between does not count.
		if alive := a.lastPulse().Alive; alive.After(counted) {
			counted = alive
			if good++; good >= 4 {
				return ""
			}
		}
	}
	return reason
}

var checkPause = 3 * time.Second

func (a *Agent) lastPulse() pulse {
	var p pulse
	dir := a.AgentDir
	if dir == "" {
		dir = a.Dir
	}
	// The agent owns this file and could replace it with a link or a pipe.
	if data, err := files.ReadForeign(filepath.Join(dir, "pulse.json"), 4<<10); err == nil {
		_ = json.Unmarshal(data, &p)
	}
	return p
}

func (a *Agent) problem(ctx context.Context, j journal) string {
	p := a.lastPulse()
	switch {
	case !p.Started.After(j.Switched) || !p.Alive.After(j.Switched) || time.Since(p.Alive) > 15*time.Second:
		return "агентът не работи в новата система"
	case p.Alive.After(time.Now().Add(5 * time.Second)), p.Contact.After(time.Now().Add(5 * time.Second)):
		// The agent writes this file itself, so impossible times prove nothing.
		return "агентът съобщава невъзможно време"
	}
	if failed := newFailures(ctx, j.Failed); len(failed) > 0 {
		return "спрели услуги: " + strings.Join(failed, ", ")
	}
	if j.Route && !defaultRoute() {
		return "новата система няма мрежа"
	}
	if !a.ConfirmLocal && !p.Contact.After(j.Switched) {
		return "новата система не успя да се свърже с управлението"
	}
	return ""
}

func newFailures(ctx context.Context, before []string) []string {
	units, err := monitor.FailedUnits(ctx, false)
	if err != nil {
		return []string{"systemd не отговаря"}
	}
	known := map[string]bool{applyUnit: true}
	for _, u := range before {
		known[u] = true
	}
	fresh := []string{}
	for _, u := range units {
		if !known[u] {
			fresh = append(fresh, u)
		}
	}
	return fresh
}

func defaultRoute() bool {
	data, _ := os.ReadFile("/proc/net/route")
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			return true
		}
	}
	return false
}

func bootID() string { return monitor.FirstLine("/proc/sys/kernel/random/boot_id") }

func activate(ctx context.Context, system, action string) (string, error) {
	return run(ctx, filepath.Join(system, "bin/switch-to-configuration"), action)
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}
