package hub

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func newStore(t *testing.T) (testHub, string) {
	t.Helper()
	s := Store{Dir: filepath.Join(t.TempDir(), "hub")}
	keys := s.Dir + "-keys"
	if err := s.Init([]string{"127.0.0.1:1"}, keys); err != nil {
		t.Fatal(err)
	}
	return open(t, s), keys
}

func invite(t *testing.T, s testHub, keys, ref string) Machine {
	t.Helper()
	_, m, err := s.Invite(ref, "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSameNameInTwoClients(t *testing.T) {
	s, keys := newStore(t)
	one, two := invite(t, s, keys, "acme/office"), invite(t, s, keys, "globex/office")
	if one.ID == two.ID || one.Number == two.Number {
		t.Fatal("двете машини се смесват")
	}
	if again := invite(t, s, keys, "acme/office"); again.ID != one.ID {
		t.Fatal("новата покана не пази ID-то")
	}
	if _, err := s.Find("office"); err == nil || !strings.Contains(err.Error(), "globex/office") {
		t.Fatalf("неясното име е прието: %v", err)
	}
	for _, ref := range []string{two.ID, two.Short(), "globex/office"} {
		if m, err := s.Find(ref); err != nil || m.ID != two.ID {
			t.Fatalf("%s: %v", ref, err)
		}
	}
	// A short name must not reach the machine of a client with a new invitation.
	if _, _, err := s.Invite("office", "test", keys, time.Hour); err == nil {
		t.Fatal("късото име подменя достъпа на клиентска машина")
	}
	if own := invite(t, s, keys, "/office"); own.Tenant != "" || own.ID == one.ID {
		t.Fatalf("машината без клиент е %+v", own)
	}
	for _, ref := range []string{"a/b/c", "Acme/office", "acme/", "../x", ""} {
		if _, _, err := s.Invite(ref, "test", keys, time.Hour); err == nil {
			t.Errorf("прието е име %q", ref)
		}
	}
}

func TestMoveKeepsIdentityAndLink(t *testing.T) {
	s, keys := newStore(t)
	m := invite(t, s, keys, "laptop")
	invite(t, s, keys, "acme/office")
	if err := s.SaveLink(keys, "laptop", Link{Result: "/x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Move(keys, "laptop", "acme/office"); err == nil {
		t.Fatal("името на друга машина е заето два пъти")
	}
	moved, err := s.Move(keys, "laptop", "acme/laptop")
	if err != nil || moved.ID != m.ID || moved.Ref() != "acme/laptop" {
		t.Fatalf("%+v %v", moved, err)
	}
	if l, err := s.LoadLink(keys, moved); err != nil || l.Result != "/x" {
		t.Fatalf("връзката с конфигурацията е загубена: %+v %v", l, err)
	}
	links := map[string]Link{}
	if files.ReadJSON(linksFile(keys), &links); len(links) != 1 {
		t.Fatalf("останала е стара връзка: %v", links)
	}
}

func TestJoinCodeLimits(t *testing.T) {
	s, keys := newStore(t)
	if _, err := s.SetMeeting([]string{"tcp://relay.example.com:44556"}); err != nil {
		t.Fatal(err)
	}
	token, c, err := s.NewJoinCode("acme", "test", keys, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, err := proto.ParseJoinCode(token)
	if err != nil {
		t.Fatal(err)
	}
	creds, _ := s.credentials()
	if e := creds["join-"+c.ID]; !e.Reusable || e.Expiry != c.Expires.Unix() || e.Relay {
		t.Fatalf("временният достъп е %+v", e)
	}
	req := proto.JoinRequest{V: 1, Code: code.Code, Secret: code.Secret, Hostname: "Office\x1b[31m" + strings.Repeat("x", 500)}
	key := func(b byte) []byte { return []byte(strings.Repeat(string(rune(b)), 32)) }
	bad := req
	bad.Secret = "x"
	if _, err := s.Join(bad, key('a'), ""); err == nil {
		t.Fatal("приета е грешна тайна")
	}
	j, err := s.Join(req, key('a'), "192.0.2.7")
	if err != nil || j.State != proto.JoinPending || strings.Contains(j.Hostname, "\x1b") || len([]rune(j.Hostname)) > 63 {
		t.Fatalf("%+v %v", j, err)
	}
	if _, err := s.Join(req, key('a'), "192.0.2.7"); err != nil {
		t.Fatalf("чакащата машина не може да попита пак: %v", err)
	}
	if _, err := s.Join(req, key('b'), ""); err == nil {
		t.Fatal("кодът приема повече машини от позволеното")
	}
	if all, err := s.Machines(); err != nil || len(all) != 0 {
		t.Fatal("чакащата машина вече е в регистъра")
	}
	if _, err := s.Approve(j.Check, "", keys, false); err == nil {
		t.Fatal("одобрено е невалидно име от машината")
	}
	m, err := s.Approve(j.Check, "acme/office", keys, false)
	if err != nil || m.Ref() != "acme/office" {
		t.Fatalf("%+v %v", m, err)
	}
	if s.Reject(j.Check) == nil {
		t.Fatal("решението може да се смени след одобрението")
	}
	if j, err = s.Join(req, key('a'), ""); err != nil || j.State != proto.JoinApproved || j.Invite == "" || j.Address != "10.199.0.2" {
		t.Fatalf("%+v %v", j, err)
	}
	if w, err := s.Waiting(); err != nil || len(w) != 0 {
		t.Fatalf("още чака: %v %v", w, err)
	}
	// The end of the code takes away the shared access and never the machine's own.
	codes, _ := s.joinCodes()
	if err := s.pruneJoins(codes, c.Expires.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	creds, _ = s.credentials()
	if _, left := creds["join-"+c.ID]; left || creds[m.ID].Pubkey == "" || len(codes) != 0 {
		t.Fatalf("остана %v", creds)
	}
	if left, _ := s.joinings(); len(left) != 0 {
		t.Fatal("старата заявка с поканата не е изтрита")
	}
}

func TestApprovalIsForOneKeyAndOneName(t *testing.T) {
	s, keys := newStore(t)
	token, c, err := s.NewJoinCode("acme", "test", keys, 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := proto.ParseJoinCode(token)
	key := func(b byte) []byte { return []byte(strings.Repeat(string(rune(b)), 32)) }
	ask := func(b byte, host string) Joining {
		j, err := s.Join(proto.JoinRequest{Code: code.Code, Secret: code.Secret, Hostname: host}, key(b), "")
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	a, b, evil := ask('a', "office"), ask('b', "office"), ask('c', "globex/office")
	if _, err := s.Approve(evil.Check, "", keys, false); err == nil {
		t.Fatal("машината си избра чужд клиент")
	}
	m, err := s.Approve(a.Check, "acme/office", keys, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(b.Check, "acme/office", keys, false); err == nil {
		t.Fatal("второто одобрение измества първата машина")
	}
	if _, err := s.Approve(b.Check, "acme/office2", keys, false); err != nil {
		t.Fatal(err)
	}
	a = ask('a', "")
	invite, err := proto.ParseInvite(a.Invite)
	if err != nil || invite.Machine != m.ID {
		t.Fatal(err)
	}
	req := proto.EnrollRequest{Machine: m.ID, Secret: invite.Secret}
	if s.Enroll(req, key('z')) == nil {
		t.Fatal("регистриран е ключ, който никой не е сверявал")
	}
	if err := s.Enroll(req, key('a')); err != nil {
		t.Fatal(err)
	}
	// An ordinary invitation afterwards is not tied to the old key.
	token, _, err = s.Invite("acme/office", "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	invite, _ = proto.ParseInvite(token)
	if err := s.Enroll(proto.EnrollRequest{Machine: m.ID, Secret: invite.Secret}, key('n')); err != nil {
		t.Fatal(err)
	}
	codes, _ := s.joinCodes()
	c.Expires = time.Now().Add(-time.Minute)
	codes[c.ID] = c
	if err := files.WriteJSON(s.path("join-codes.json"), codes); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(evil.Check, "acme/late", keys, false); err == nil {
		t.Fatal("одобрена е машина с изтекъл код")
	}
}

func TestInterruptedApprovalIsRepeated(t *testing.T) {
	s, keys := newStore(t)
	token, _, err := s.NewJoinCode("", "test", keys, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := proto.ParseJoinCode(token)
	key := []byte(strings.Repeat("k", 32))
	req := proto.JoinRequest{Code: code.Code, Secret: code.Secret, Hostname: "pc1"}
	j, err := s.Join(req, key, "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Approve(j.Check, "/pc1", keys, false)
	if err != nil {
		t.Fatal(err)
	}
	// As if the power went out before the request was saved.
	if err := s.saveJoining(j); err != nil {
		t.Fatal(err)
	}
	again, err := s.Approve(j.Check, "/pc1", keys, false)
	if err != nil || again.ID != first.ID {
		t.Fatalf("%v %v", again.ID, err)
	}
	// Or after the request and before the machine. The approval is not live then.
	broken, _ := s.Find("pc1")
	broken.InviteHash = first.InviteHash
	if err := s.Save(broken); err != nil {
		t.Fatal(err)
	}
	if j, err = s.Join(req, key, ""); err != nil || j.State != proto.JoinPending || j.Invite != "" {
		t.Fatalf("предава се мъртва покана: %+v %v", j, err)
	}
	if w, _ := s.Waiting(); len(w) != 1 {
		t.Fatal("машината не чака отново")
	}
}

func TestAmbiguousReferences(t *testing.T) {
	s, keys := newStore(t)
	invite(t, s, keys, "acme/office")
	invite(t, s, keys, "/office")
	if _, _, err := s.Invite("office", "test", keys, time.Hour); err == nil {
		t.Fatal("неясно име получава нова покана")
	}
	other := invite(t, s, keys, "acme/pc1")
	invite(t, s, keys, "globex/"+other.Short())
	if m, err := s.Find(other.Short()); err == nil {
		t.Fatalf("името е взето за ID: %s", m.Ref())
	}
	if m, err := s.Find(other.ID); err != nil || m.ID != other.ID {
		t.Fatal(err)
	}
}

func TestAnotherCodeForTheSameMachine(t *testing.T) {
	s, keys := newStore(t)
	ask := func(max int) func(byte) (Joining, error) {
		token, _, err := s.NewJoinCode("acme", "test", keys, max, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := proto.ParseJoinCode(token)
		return func(b byte) (Joining, error) {
			return s.Join(proto.JoinRequest{Code: code.Code, Secret: code.Secret, Hostname: "pc" + string(rune(b))}, []byte(strings.Repeat(string(rune(b)), 32)), "")
		}
	}
	first, second := ask(1), ask(2)
	a, err := first('a')
	if err != nil {
		t.Fatal(err)
	}
	if b, err := second('a'); err != nil || b.State != proto.JoinPending {
		t.Fatal(err)
	}
	if w, _ := s.Waiting(); len(w) != 1 {
		t.Fatalf("една машина чака %d пъти", len(w))
	}
	m, err := s.Approve(a.Check, "acme/pca", keys, false)
	if err != nil {
		t.Fatal(err)
	}
	// Any valid code leads the same key to the same approval.
	for _, code := range []func(byte) (Joining, error){first, second} {
		if j, err := code('a'); err != nil || j.Machine != m.ID || j.Invite == "" {
			t.Fatalf("%+v %v", j, err)
		}
	}
	expired, _ := s.Find(m.ID)
	expired.InviteExpires = time.Now().Add(-time.Minute)
	if err := s.Save(expired); err != nil {
		t.Fatal(err)
	}
	if j, err := second('a'); err != nil || j.State != proto.JoinPending {
		t.Fatalf("предава се изтекла покана: %+v %v", j, err)
	}
	// A full code must not end the request that already waits elsewhere.
	full := ask(1)
	if _, err := full('z'); err != nil {
		t.Fatal(err)
	}
	if _, err := full('a'); err == nil {
		t.Fatal("пълният код приема още")
	}
	if j, err := second('a'); err != nil || j.State != proto.JoinPending {
		t.Fatalf("чакащата заявка е загубена: %+v %v", j, err)
	}
	if _, err := first('b'); err == nil {
		t.Fatal("смяната на кода освободи място")
	}
	// Revoke ends the approval. The machine may ask again and waits.
	if err := s.Revoke(m.ID); err != nil {
		t.Fatal(err)
	}
	if j, err := second('a'); err != nil || j.State != proto.JoinPending || j.Invite != "" {
		t.Fatalf("отнетата машина получава %+v %v", j, err)
	}
}
