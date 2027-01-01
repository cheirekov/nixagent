package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

var errWoken = errors.New("прекъснато от нов резултат")

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (a *Agent) poll(ctx context.Context, c *http.Client, wait int) error {
	report := a.collect(ctx)
	a.mu.Lock()
	addrs := a.state.Trust.Addrs
	addr := addrs[a.addr%len(addrs)]
	req := proto.PollRequest{
		V: proto.Version, TrustSeq: a.state.Trust.Seq, LastOrder: a.state.LastOrder, Wait: wait,
		Report: report, Results: batch(a.state.Results),
	}
	if !time.Now().Before(a.retryNotice) {
		seq := a.notice.Seq
		req.NoticeSeq = &seq
	}
	a.mu.Unlock()

	snapshot := a.prepareInventory(ctx, report.System)
	req.InventoryHash = snapshot.Hash
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	woken := make(chan struct{})
	go func() {
		select {
		case <-a.wake:
			close(woken)
			cancel()
		case <-done:
		}
	}()
	var res proto.PollResponse
	if err := post(pctx, c, addr, "/v1/poll", req, &res); err != nil {
		select {
		case <-woken:
			return errWoken
		default:
			return fmt.Errorf("%s: %w", addr, err)
		}
	}
	if err := a.accept(res); err != nil {
		return err
	}
	if res.WantInventory && snapshot.Inventory.V == proto.Version {
		a.sendInventory(ctx, c, addr, snapshot)
	}
	return nil
}

// maxResult and the batch size stay well below the request limit of the hub.
const maxResult = 1 << 20

func batch(all []proto.Result) []proto.Result {
	out, size := []proto.Result{}, 0
	for _, r := range all {
		size += len(r.Data) + 8<<10
		if len(out) > 0 && size > maxResult {
			break
		}
		out = append(out, r)
	}
	return out
}

func (a *Agent) accept(res proto.PollResponse) error {
	if res.V != proto.Version {
		return fmt.Errorf("управлението говори версия %d", res.V)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hear(res.Time)
	if res.Trust != nil {
		if err := a.adoptTrust(*res.Trust); err != nil {
			log.Printf("новото доверие не е прието: %v", err)
		}
	}
	if res.Carrier != nil {
		if !a.acceptCarriers([]proto.Carrier{*res.Carrier}) {
			// Omit notice_seq for the next long poll instead of spinning on a bad signature.
			a.retryNotice = time.Now().Add(time.Minute)
		}
	}
	// Nothing below counts until it is on disk.
	before := a.state
	changed := false
	var opened []queued

	acked := map[uint64]bool{}
	for _, s := range res.Acked {
		acked[s] = true
	}
	keep := a.state.Results[:0:0]
	for _, r := range a.state.Results {
		if acked[r.Seq] {
			changed = true
		} else {
			keep = append(keep, r)
		}
	}
	a.state.Results = keep
	if len(acked) > 0 && len(keep) > 0 {
		signal(a.wake)
	}

	sort.Slice(res.Tasks, func(i, j int) bool { return res.Tasks[i].Seq < res.Tasks[j].Seq })
	for _, t := range res.Tasks {
		if a.known(t.Seq) {
			continue
		}
		changed = true
		now := a.now()
		order, err := a.checkTask(t, now)
		if err == nil && order.Action == proto.ActionSession {
			q := queued{Task: t, Order: order}
			if err = a.admitSession(q); err == nil {
				opened = append(opened, q)
				continue
			}
		}
		if err != nil {
			log.Printf("отказана задача %d: %v", t.Seq, err)
			a.state.Results = append(a.state.Results, proto.Result{
				Seq: t.Seq, Action: order.Action, Status: proto.StatusRejected, Message: err.Error(), Time: now.UTC(),
			})
			signal(a.wake)
			continue
		}
		a.state.Queue = append(a.state.Queue, queued{Task: t, Order: order})
	}
	if changed {
		if err := a.save(); err != nil {
			a.state = before
			return err
		}
	}
	for _, q := range opened {
		// Never blocks, because the state admits no more than the channel holds.
		a.sessions <- q
	}
	signal(a.work)
	return nil
}

func (a *Agent) known(seq uint64) bool {
	for _, q := range a.state.Queue {
		if q.Task.Seq == seq {
			return true
		}
	}
	for _, r := range a.state.Results {
		if r.Seq == seq {
			return true
		}
	}
	for _, q := range a.state.Sessions {
		if q.Task.Seq == seq {
			return true
		}
	}
	return false
}

// OfferTrust leaves a signed trust document for the running agent, for the case
// in which the machine can no longer reach any hub it knows.
func (a *Agent) OfferTrust(env proto.Envelope) error {
	if _, err := a.openTrust(env); err != nil {
		return err
	}
	return files.WriteJSON(a.path("trust.new"), env)
}

func (a *Agent) importTrust() {
	var env proto.Envelope
	if files.ReadJSON(a.path("trust.new"), &env) != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.openTrust(env); err == nil {
		if err := a.adoptTrust(env); err != nil {
			log.Printf("новото доверие не е записано, ще опитам пак: %v", err)
			return
		}
	}
	os.Remove(a.path("trust.new"))
}

func (a *Agent) openTrust(env proto.Envelope) (proto.Trust, error) {
	var t proto.Trust
	if err := proto.Open(proto.DomainTrust, a.state.Trust.Recovery, env, &t); err != nil {
		return t, err
	}
	if err := t.Validate(); err != nil {
		return t, err
	}
	if t.Seq <= a.state.Trust.Seq {
		return t, errors.New("това доверие е по-старо от текущото")
	}
	return t, nil
}

// adoptTrust takes effect only after it is on disk. The caller holds the lock.
func (a *Agent) adoptTrust(env proto.Envelope) error {
	t, err := a.openTrust(env)
	if err != nil {
		return err
	}
	next := a.state
	next.Trust = t
	// The recovery key cannot change yet, so the newest documents are enough.
	next.TrustChain = append(slices.Clone(a.state.TrustChain), env)
	if n := len(next.TrustChain); n > 16 {
		next.TrustChain = next.TrustChain[n-16:]
	}
	if err := files.WriteJSON(a.path("state.json"), next); err != nil {
		return err
	}
	a.state = next
	return nil
}

// verify checks everything about a task that does not depend on what the machine
// has already done. It runs on receipt and again right before the work starts.
func (a *Agent) verify(t proto.Task, trust proto.Trust, now time.Time) (proto.Order, proto.Release, error) {
	var o proto.Order
	var r proto.Release
	if err := proto.Open(proto.DomainOrder, trust.Operator, t.Order, &o); err != nil {
		return o, r, fmt.Errorf("поръчка: %w", err)
	}
	switch {
	case o.V != proto.Version:
		return o, r, errors.New("неподдържана версия на поръчката")
	case o.Seq != t.Seq:
		return o, r, errors.New("номерът на поръчката не съвпада")
	case o.Machine != a.state.Machine || o.Project != a.state.Project:
		return o, r, errors.New("поръчката е за друга машина")
	case !now.Before(o.Expires):
		return o, r, errors.New("поръчката е с изтекъл срок")
	}
	supported := false
	for _, c := range a.capabilities() {
		supported = supported || c == o.Action
	}
	if !supported {
		return o, r, fmt.Errorf("действието %q не е разрешено на тази машина", o.Action)
	}
	if o.Action == proto.ActionSession {
		if o.Created.After(now.Add(5 * time.Minute)) {
			return o, r, errors.New("поръчката е от бъдещето, сверете часовниците")
		}
		if long := o.Expires.Sub(o.Created); long <= 0 || long > a.SessionMax {
			return o, r, fmt.Errorf("машината допуска сесии до %s", a.SessionMax)
		}
		return o, r, nil
	}
	if o.Action == proto.ActionConfig || o.Action == proto.ActionProcesses || o.Action == proto.ActionConnections {
		return o, r, nil
	}
	if t.Release == nil {
		return o, r, errors.New("липсва разрешение за издание")
	}
	if err := proto.Open(proto.DomainRelease, trust.Release, *t.Release, &r); err != nil {
		return o, r, fmt.Errorf("издание: %w", err)
	}
	switch {
	case r.V != proto.Version:
		return o, r, errors.New("неподдържана версия на изданието")
	case r.Machine != a.state.Machine || r.Project != a.state.Project:
		return o, r, errors.New("изданието е за друга машина")
	case r.Kind != a.Kind:
		return o, r, fmt.Errorf("изданието е за %s, а тук е %s", r.Kind, a.Kind)
	case !proto.ValidStorePath(r.Path):
		return o, r, errors.New("невалиден път в Nix store")
	case r.Seq != o.Release:
		return o, r, errors.New("поръчката сочи друго издание")
	case !now.Before(r.Expires):
		return o, r, errors.New("разрешението за изданието е изтекло")
	}
	return o, r, nil
}

// checkTask accepts a new task exactly once. The caller holds the lock.
func (a *Agent) checkTask(t proto.Task, now time.Time) (proto.Order, error) {
	o, r, err := a.verify(t, a.state.Trust, now)
	switch {
	case err != nil:
		return o, err
	case o.Seq <= a.state.LastOrder:
		return o, errors.New("поръчката вече е изпълнявана или е стара")
	case t.Release != nil && r.Seq < a.state.LastRelease:
		return o, errors.New("изданието е по-старо от вече прието")
	}
	if r.Seq > a.state.LastRelease {
		a.state.LastRelease = r.Seq
	}
	a.state.LastOrder = o.Seq
	if o.Created.After(a.state.TimeFloor) {
		a.state.TimeFloor = o.Created
	}
	return o, nil
}

// recheck verifies a queued task against the present trust and time.
func (a *Agent) recheck(t proto.Task) (proto.Release, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, r, err := a.verify(t, a.state.Trust, a.now())
	if err == nil && o.Action == proto.ActionApply && r.Seq < a.state.LastRelease {
		err = errors.New("поръчката е изместена от по-ново издание")
	}
	if err == nil && changes(o.Action) {
		// Whoever gave a newer order has changed their mind. Orders that only read
		// neither cancel nor get cancelled.
		for _, q := range a.state.Queue {
			if q.Order.Seq > o.Seq && changes(q.Order.Action) {
				return r, fmt.Errorf("поръчката е отменена от по-нова (%d)", q.Order.Seq)
			}
		}
	}
	return r, err
}

func changes(action string) bool {
	return action == proto.ActionStage || action == proto.ActionApply
}

func (a *Agent) worker(ctx context.Context) {
	for {
		a.mu.Lock()
		var next *queued
		// After a restart the clock is unknown until the first contact.
		if len(a.state.Queue) > 0 && !a.heard.IsZero() {
			q := a.state.Queue[0]
			next = &q
			a.activity = q.Order.Action
		}
		a.mu.Unlock()
		if next == nil {
			select {
			case <-ctx.Done():
				return
			case <-a.work:
			}
			continue
		}
		signal(a.wake)
		log.Printf("задача %d: %s", next.Order.Seq, next.Order.Action)
		data, message, err := a.execute(ctx, *next)
		if ctx.Err() != nil {
			return // The task stays queued and is resumed by the next process.
		}
		r := proto.Result{Seq: next.Order.Seq, Action: next.Order.Action, Status: proto.StatusOK, Message: message, Data: data}
		if err != nil {
			r.Status, r.Message = proto.StatusFailed, err.Error()
		}
		log.Printf("задача %d: %s %s", r.Seq, r.Status, r.Message)
		// The next task waits until this result is on disk.
		for !a.record(r) {
			if !sleep(ctx, 5*time.Second) {
				return
			}
		}
		signal(a.wake)
	}
}

// record replaces the finished task with its result, on disk first.
func (a *Agent) record(r proto.Result) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.Time = a.now().UTC()
	next := a.state
	next.Queue = a.state.Queue[1:]
	next.Results = append(append([]proto.Result{}, a.state.Results...), r)
	if err := files.WriteJSON(a.path("state.json"), next); err != nil {
		log.Printf("резултатът не е записан, ще опитам пак: %v", err)
		return false
	}
	a.state, a.activity = next, ""
	return true
}

func (a *Agent) execute(ctx context.Context, q queued) (json.RawMessage, string, error) {
	if q.Order.Action == proto.ActionApply {
		message, err := a.apply(ctx, q)
		return nil, message, err
	}
	r, err := a.recheck(q.Task)
	if err != nil {
		return nil, "", err
	}
	switch q.Order.Action {
	case proto.ActionConfig:
		data, err := a.export()
		return data, "", err
	case proto.ActionProcesses, proto.ActionConnections:
		message, err := a.watchProcesses(ctx, q.Order)
		return nil, message, err
	case proto.ActionStage:
		return nil, "свалено и проверено", a.stage(ctx, r)
	}
	return nil, "", errors.New("непознато действие")
}

func checkHost(r proto.Release) error {
	if host, _ := os.Hostname(); r.Hostname != "" && r.Hostname != host {
		return fmt.Errorf("изданието е за %s, а машината се казва %s", r.Hostname, host)
	}
	return nil
}

// stage downloads the exact closure and pins it. It cannot build: an output
// path without its derivation can only be substituted.
func (a *Agent) stage(ctx context.Context, r proto.Release) error {
	if err := checkHost(r); err != nil {
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/nix/store", &fs); err == nil && fs.Bavail*uint64(fs.Bsize) < 1<<30 {
		return errors.New("под 1 GiB свободно място за Nix")
	}
	roots := a.path("gcroots")
	if err := os.MkdirAll(roots, 0o700); err != nil {
		return err
	}
	root := filepath.Join(roots, fmt.Sprintf("release-%012d", r.Seq))
	ctx, cancel := context.WithTimeout(ctx, 12*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nix-store", "--realise", r.Path, "--add-root", root,
		"--option", "max-jobs", "0", "--option", "builders", "", "--option", "fallback", "false",
		"--option", "require-sigs", "true",
		// A path that was missing a minute ago may have been published since.
		"--option", "narinfo-cache-negative-ttl", "0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("свалянето не успя: %w: %s", err, tail(string(out)))
	}
	digest, err := proto.ClosureDigest(ctx, r.Path)
	if err != nil {
		return err
	}
	if digest != r.Digest {
		os.Remove(root)
		return errors.New("съдържанието се различава от одобреното, изданието няма да се ползва")
	}
	a.mu.Lock()
	next := a.state
	next.Staged, next.StagedRelease = r.Path, r.Seq
	if err = files.WriteJSON(a.path("state.json"), next); err == nil {
		a.state = next
	}
	a.mu.Unlock()
	if err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(roots, "release-*"))
	sort.Strings(old)
	for len(old) > 3 {
		os.Remove(old[0])
		old = old[1:]
	}
	return nil
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 1500 {
		return "…" + string(r[len(r)-1500:])
	}
	return s
}

type Export struct {
	Source Source            `json:"source"`
	Files  map[string]string `json:"files"`
	Errors map[string]string `json:"errors"`
}

// export returns only files that the machine's own configuration lists.
func (a *Agent) export() (json.RawMessage, error) {
	e := Export{Source: a.source(), Files: map[string]string{}, Errors: map[string]string{}}
	budget := int64(512 << 10)
	for _, p := range e.Source.Export {
		data, err := readRegular(p, budget, a.Kind == proto.KindNixOS)
		if err != nil {
			e.Errors[p] = err.Error()
			continue
		}
		budget -= int64(len(data))
		e.Files[p] = string(data)
	}
	data, err := json.Marshal(e)
	if err == nil && len(data) > maxResult {
		return nil, errors.New("файловете за изтегляне са твърде големи")
	}
	return data, err
}

// protected follows links itself and returns the final path, if only root can
// decide what it leads to. Without this a user could replace an exported file
// with a link to a secret.
func protected(p string, depth int) (string, error) {
	if depth > 20 || !filepath.IsAbs(p) {
		return "", errors.New("неподдържан път")
	}
	at := "/"
	parts := strings.Split(strings.Trim(filepath.Clean(p), "/"), "/")
	for i, part := range parts {
		at = filepath.Join(at, part)
		st, err := os.Lstat(at)
		if err != nil {
			return "", err
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
			return "", errors.New("пътят не е само на root")
		}
		if st.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(at)
			if err != nil {
				return "", err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(at), target)
			}
			return protected(filepath.Join(append([]string{target}, parts[i+1:]...)...), depth+1)
		}
		// The store is group writable, but only for Nix builders through the daemon.
		if st.Mode().Perm()&0o022 != 0 && at != "/nix/store" {
			return "", errors.New("пътят може да се променя и от друг освен root")
		}
	}
	return at, nil
}

func readRegular(p string, limit int64, system bool) ([]byte, error) {
	if system {
		var err error
		if p, err = protected(p, 0); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("не е обикновен файл")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("файлът е твърде голям")
	}
	return data, err
}
