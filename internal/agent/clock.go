package agent

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Orders and releases expire, so somebody has to say what time it is. A clock
// that NTP keeps is trusted alone. Many machines have a wrong clock, and there
// the hub says the time, but it can neither turn it back nor hold it still.

// synchronized asks the kernel, which needs no privileges. The kernel withdraws
// the mark by itself some hours after the last correction. A variable only so
// that tests can choose.
var synchronized = func() bool {
	const timeError = 5 // TIME_ERROR in adjtimex(2)
	var t syscall.Timex
	state, err := syscall.Adjtimex(&t)
	return err == nil && state != timeError
}

// clockStep limits how often the time alone is written to the disk.
const clockStep = 10 * time.Minute

// hear takes the time from an answer of the hub. The caller holds the lock.
func (a *Agent) hear(hub time.Time) {
	own, synced := time.Now(), synchronized()
	next := own
	if !synced {
		next = a.state.Clock
		if !a.heard.IsZero() {
			// A little slower than our own count, so that an honest hub is never
			// left behind by a machine whose clock runs fast.
			passed := own.Sub(a.heard)
			next = next.Add(passed - passed/1000)
		}
		if hub.After(next) {
			next = hub
		}
	}
	if a.heard.IsZero() || synced != a.synced {
		if synced {
			log.Print("часовникът е сверен, сроковете се смятат по него")
		} else {
			log.Print("часовникът не е сверен, сроковете се смятат по часа на управлението")
		}
	}
	a.state.Clock, a.heard, a.synced = next.UTC().Round(0), own, synced
	if d := a.state.Clock.Sub(a.savedClock); d > -clockStep && d < clockStep {
		return
	}
	// A full disk must not stop the reports. The next try is after another step.
	a.savedClock = a.state.Clock
	if err := a.save(); err != nil {
		log.Printf("часът не е записан: %v", err)
	}
}

// now is the time by which signed documents expire. The caller holds the lock.
func (a *Agent) now() time.Time {
	if synchronized() {
		return time.Now()
	}
	now := a.state.Clock
	if !a.heard.IsZero() {
		now = now.Add(time.Since(a.heard))
	}
	for _, floor := range []time.Time{a.state.TimeFloor, systemDate()} {
		if floor.After(now) {
			now = floor
		}
	}
	return now
}

// systemDate is the day of the nixpkgs revision in the running system, or zero
// when its version does not carry one.
func systemDate() time.Time {
	data, _ := os.ReadFile(filepath.Join(currentLink, "etc/os-release"))
	for _, line := range strings.Split(string(data), "\n") {
		version, ok := strings.CutPrefix(line, "BUILD_ID=")
		if !ok {
			continue
		}
		for _, part := range strings.Split(strings.Trim(version, "\"'"), ".") {
			if day, err := time.Parse("20060102", part); err == nil {
				return day
			}
		}
	}
	return time.Time{}
}
