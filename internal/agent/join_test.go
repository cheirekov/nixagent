package agent

import (
	"context"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestJoinWaitsForApproval(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	token, _, err := s.NewJoinCode("acme", "test", keys(s), 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, err := proto.ParseJoinCode(token)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{Dir: t.TempDir(), Kind: proto.KindHome, Interval: time.Second}
	type answer struct {
		res proto.JoinResponse
		err error
	}
	done := make(chan answer, 1)
	go func() { res, err := a.Join(context.Background(), code); done <- answer{res, err} }()
	eventually(t, "машината чака", func() bool { w, _ := s.Waiting(); return len(w) == 1 })
	k, err := a.JoinKey()
	if err != nil {
		t.Fatal(err)
	}
	if w, _ := s.Waiting(); w[0].Check != proto.JoinCheck(k) || w[0].Tenant != "acme" {
		t.Fatalf("%+v", w[0])
	}
	m, err := s.Approve(proto.JoinCheck(k), "office", keys(s), false)
	if err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil {
		t.Fatal(got.err)
	}
	invite, err := proto.ParseInvite(got.res.Invite)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Enroll(context.Background(), invite); err != nil {
		t.Fatal(err)
	}
	start(t, a)
	eventually(t, "първи отчет", func() bool { st, _ := s.Status(m.ID); return !st.Seen.IsZero() })

	// A hub that was taken over cannot bring its own release key with the approval.
	other, _ := setup(t)
	foreign, _, err := other.Invite("office", "test", keys(other), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if CheckJoined(code, proto.JoinResponse{Invite: foreign}) == nil {
		t.Fatal("прието е одобрение с чужди ключове")
	}
	if CheckJoined(code, proto.JoinResponse{Invite: got.res.Invite, Address: "10.199.0.2\nx", Credential: "x"}) == nil {
		t.Fatal("приет е неразбираем достъп")
	}
}
