package hub

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

const OfflineAfter = 3 * time.Minute

func Online(st Status, now time.Time) bool {
	return !st.Seen.IsZero() && now.Sub(st.Seen) < OfflineAfter
}

// Alarms lists what needs the administrator's attention.
func Alarms(m Machine, st Status, last *proto.Result, expected string, trust uint64, now time.Time) []string {
	out := []string{}
	add := func(format string, args ...any) { out = append(out, printable(fmt.Sprintf(format, args...))) }
	if m.Notice != "" {
		add("%s", m.Notice)
	}
	if len(m.Key) == 0 {
		return append(out, "чака регистрация")
	}
	if st.Seen.IsZero() {
		return append(out, "още не се е обаждала")
	}
	if !Online(st, now) {
		add("няма връзка от %s", Ago(now.Sub(st.Seen)))
	}
	r := st.Report
	for _, d := range r.Disks {
		if d.Total > 0 && float64(d.Free)/float64(d.Total) < 0.10 {
			add("дискът %s е почти пълен, свободни са %s", d.Mount, Bytes(d.Free))
		}
	}
	if r.MemTotal > 0 && float64(r.MemAvailable)/float64(r.MemTotal) < 0.07 {
		add("паметта е почти изчерпана")
	}
	if r.TempC >= 90 {
		add("температура %.0f °C", r.TempC)
	}
	if r.MonitorUnavailable {
		add("мониторът не отговаря или върна невалидни данни")
	} else if r.FailedUnits == nil {
		add("състоянието на услугите е неизвестно")
	} else if len(r.FailedUnits) > 0 {
		add("спрели услуги: %s", strings.Join(r.FailedUnits, ", "))
	}
	if r.RebootNeeded {
		add("нужен е рестарт")
	}
	if math.Abs(st.ClockSkew) > 120 {
		add("часовникът се разминава с %s", Ago(time.Duration(math.Abs(st.ClockSkew))*time.Second))
	}
	if st.LastOrder >= m.NextOrder {
		add("машината е получавала задачи от друго копие на управлението")
	}
	if st.TrustSeq > trust {
		add("машината познава по-нови адреси и ключове от това управление")
	}
	if expected != "" && r.System != expected {
		add("системата е сменена на място, извън nixagent")
	}
	if last != nil && last.Status != proto.StatusOK {
		add("задача %d (%s) не успя: %s", last.Seq, last.Action, last.Message)
	}
	return out
}

func Ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d сек", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d ч", int(d.Hours()))
	}
	return fmt.Sprintf("%d дни", int(d.Hours()/24))
}

func Bytes(b uint64) string {
	if b < 1<<30 {
		return fmt.Sprintf("%.0f MiB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
}
