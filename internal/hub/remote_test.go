package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// The administrator's process must never see what belongs to the hub alone.
func TestRegistryKeepsItsSecrets(t *testing.T) {
	hub, keys := newStore(t)
	s := hub.Store
	n, err := s.SetNetwork([]string{"tcp://relay.example.com:44556"})
	if err != nil {
		t.Fatal(err)
	}
	admin := Admin{s}
	token, _, err := admin.NewJoinCode("acme", "test", keys, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := proto.ParseJoinCode(token)
	j, err := s.Join(proto.JoinRequest{V: 1, Code: code.Code, Secret: code.Secret, Hostname: "pc1"}, bytes.Repeat([]byte{1}, 32), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Approve(j.Check, "", keys, false); err != nil {
		t.Fatal(err)
	}
	// The machine lost the approval, so it waits again with old access on file.
	m, _ := s.Find("acme/pc1")
	m.InviteHash = ""
	if err := s.Save(m); err != nil {
		t.Fatal(err)
	}
	stored, _ := s.joinings()
	if len(stored) != 1 || stored[0].Credential == "" || stored[0].Invite == "" {
		t.Fatal("тестът има нужда от стар достъп")
	}
	key, _ := os.ReadFile(filepath.Join(s.Dir, "hub.key"))
	secrets := []string{n.Secret, strings.TrimSpace(string(key)), stored[0].Credential, stored[0].Invite}
	for name := range actions {
		q, _ := json.Marshal(request{Action: name, ID: m.ID, Ref: "acme/pc1", To: "acme/pc1", Check: j.Check, Limit: 10, Addresses: n.Peers})
		data, _ := json.Marshal(respond(s, q))
		for _, secret := range secrets {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s показва тайна", name)
			}
		}
	}
}

func TestRegistryRefusesOddRequests(t *testing.T) {
	hub, _ := newStore(t)
	invite(t, hub, hub.Dir+"-keys", "pc1")
	for _, line := range []string{
		"", "null", "[]", "{", `{"action":"views"} {}`, `{"action":"exec"}`, `{"action":"views","file":"x"}`,
		`{"action":"inventory","id":"../../x"}`, `{"action":"results","id":"pc1","limit":1}`, `{"action":"stop-processes","id":".."}`,
		`{"action":"put-invite"}`, `{"action":"put-join-code"}`, `{"action":"put-order"}`, `{"action":"put-notice"}`,
	} {
		if a := respond(hub.Store, []byte(line)); a.Error == nil {
			t.Errorf("прието %q", line)
		}
	}
	m, _ := hub.Find("pc1")
	for _, limit := range []int{-1, 1 << 40} {
		if _, err := hub.Results(m.ID, limit); err != nil {
			t.Error(limit, err)
		}
	}
	if err := hub.PutNetworkKey(m.ID, m.InviteHash, "кратък"); err == nil {
		t.Error("приет е невалиден ключ за мрежата")
	}
	if err := hub.PutNetworkKey(m.ID, "", strings.Repeat("A", 43)+"="); err == nil {
		t.Error("приет е ключ без покана")
	}
}

// A request that names every field must arrive with every field.
func TestRequestsKeepTheirMeaning(t *testing.T) {
	hub, _ := newStore(t)
	for _, err := range []error{errTaken, errNoMachine, os.ErrNotExist} {
		w := &wireError{Message: "x"}
		for code, target := range wireCodes {
			if target == err {
				w.Code = code
			}
		}
		if !errors.Is(w, err) {
			t.Error("грешката губи смисъла си", err)
		}
	}
	m := invite(t, hub, hub.Dir+"-keys", "pc1")
	if _, err := hub.Result(m.ID, 9); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	if _, err := hub.Find("none"); !errors.Is(err, errNoMachine) {
		t.Error(err)
	}
	if v, err := hub.Sample(m.ID, 1); v != nil || err != nil {
		t.Error(v, err)
	}
	// Every Registry method has an action and the other way round.
	if methods := reflect.TypeOf((*Registry)(nil)).Elem().NumMethod(); methods != len(actions)-1 {
		t.Errorf("%d метода и %d действия", methods, len(actions)-1)
	}
}

func lying(t *testing.T, answers ...string) *Remote {
	t.Helper()
	file := filepath.Join(t.TempDir(), "answers")
	h, _ := json.Marshal(hello{registryVersion, time.Now().Add(time.Hour)})
	files.Write(file, []byte(`{"result":`+string(h)+"}\n"+strings.Join(answers, "\n")+"\n"))
	r, err := StartRemote(exec.Command("sh", "-c", `while read -r q && read -r a <&3; do printf '%s\n' "$a"; done 3<"$0"`, file), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if err := r.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAnswersOfAHostileRegistry(t *testing.T) {
	const a, b = "00000000-0000-0000-0000-00000000000a", "00000000-0000-0000-0000-00000000000b"
	machine := func(id, name string) string { return fmt.Sprintf(`{"result":{"id":%q,"name":%q}}`, id, name) }
	find := func(ref string) func(*Remote) error {
		return func(r *Remote) error { _, err := r.Find(ref); return err }
	}
	reject := func(r *Remote) error { return r.Reject("x") }
	meeting := func(r *Remote) error { _, err := r.Meeting(); return err }
	set := func(r *Remote) error { _, err := r.SetMeeting([]string{"tcp://a:1"}); return err }
	relays := func(r *Remote) error { _, err := r.Relays(); return err }
	waiting := func(r *Remote) error { _, err := r.Waiting(); return err }
	for name, c := range map[string]struct {
		answer string
		do     func(*Remote) error
		change bool
	}{
		"път като ID":         {machine("../../x", "pc1"), find("pc1"), false},
		"невъзможно име":      {machine(a, "a;b"), find("a;b"), false},
		"огромна машина":      {machine(a, strings.Repeat("x", maxOrdinary)), find("pc1"), false},
		"друго ID":            {machine(b, "pc1"), find(a), false},
		"друго име":           {machine(b, "pc2"), find("pc1"), false},
		"име вместо ID":       {machine(b, a), find(a), false},
		"друг клиент":         {machine(b, "pc1"), find("acme/pc1"), false},
		"празна машина":       {`{"result":null}`, find("pc1"), false},
		"друга за покана":     {machine(b, "pc1"), func(r *Remote) error { _, err := r.PutInvite(Machine{ID: a}, 1, "", time.Now()); return err }, true},
		"команда в мрежата":   {`{"result":{"name":"x;reboot","peers":[]}}`, meeting, false},
		"парола в адреса":     {`{"result":{"name":"good","peers":["tcp://a:b@c:1"]}}`, meeting, false},
		"няма мрежа":          {`{"result":null}`, set, true},
		"други адреси":        {`{"result":{"name":"good","peers":["tcp://b:1"]}}`, set, true},
		"адрес на relay":      {`{"result":[{"name":"r","addresses":["x"]}]}`, relays, false},
		"име на relay":        {`{"result":[{"name":"r\u001b","addresses":[]}]}`, relays, false},
		"код за сверка":       {`{"result":[{"check":"x\ny"}]}`, waiting, false},
		"празно потвърждение": {"{}", reject, true},
		"лъжливо":             {`{"result":false}`, reject, true},
		"два отговора":        {`{"result":null} {"result":null}`, reject, true},
		"поздрав":             {"добре дошли", reject, true},
	} {
		r := lying(t, c.answer, `{"result":null}`)
		err := c.do(r)
		if err == nil {
			t.Errorf("%s: прието", name)
			continue
		}
		if strings.Contains(err.Error(), "може да е записана") != c.change {
			t.Errorf("%s: неясен край: %v", name, err)
		}
		if r.Reject("x") == nil {
			t.Errorf("%s: връзката се ползва след повреда", name)
		}
	}
	r := lying(t, `{"error":{"message":"a\u001b[2Jb\nc"}}`, `{"result":null}`)
	if _, err := r.Find("pc1"); err == nil || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("%q", err)
	}
	if err := r.Reject("x"); err != nil {
		t.Error("отказ прекъсва връзката", err)
	}
	if r.Skew < 59*time.Minute {
		t.Error("разликата в часовниците не е видяна", r.Skew)
	}
}

func TestSilentRegistryDoesNotHang(t *testing.T) {
	r := lying(t)
	r.limit = 100 * time.Millisecond
	// The process stays alive and says nothing more.
	silent, end := io.Pipe()
	t.Cleanup(func() { end.Close() })
	r.lines = bufio.NewScanner(silent)
	if err := r.Reject("x"); err == nil || !strings.Contains(err.Error(), "навреме") || !strings.Contains(err.Error(), "може да е записана") {
		t.Fatal(err)
	}
}

// The registry shows one trust document for checking and another one after it.
type changingTrust struct {
	Registry
	reads int
}

func (c *changingTrust) Trust() (StoredTrust, error) {
	t, err := c.Registry.Trust()
	if c.reads++; c.reads > 1 && err == nil {
		t.Envelope = &proto.Envelope{Payload: []byte("evil"), Sig: []byte("evil")}
	}
	return t, err
}

func (c *changingTrust) PutNotice(proto.Carrier) error { return nil }

func TestNoticeCarriesTheCheckedTrust(t *testing.T) {
	hub, keys := newStore(t)
	if _, err := hub.SetMeeting([]string{"tcp://relay.example.com:1"}); err != nil {
		t.Fatal(err)
	}
	good, _ := hub.Trust()
	c, _, err := Admin{&changingTrust{Registry: hub.Registry}}.SignNotice(keys, nil)
	if err != nil || !bytes.Equal(c.Trust.Sig, good.Envelope.Sig) {
		t.Fatal("известието носи непроверено доверие", err)
	}
}

func TestInterruptedRemoteDoesNotHang(t *testing.T) {
	r, err := StartRemote(exec.Command("sleep", "60"), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	began := time.Now()
	err = r.Open(ctx)
	r.Close()
	if err == nil || time.Since(began) > 10*time.Second {
		t.Fatal(err, time.Since(began))
	}
}

func TestMessagesOfTheProcessAreCleaned(t *testing.T) {
	var out bytes.Buffer
	c := &cleanLines{to: &out}
	c.Write([]byte("Permission "))
	c.Write([]byte("denied\x1b[2J\r\nnext\n"))
	if out.String() != "Permission denied?[2J\nnext\n" {
		t.Fatalf("%q", out.String())
	}
}
