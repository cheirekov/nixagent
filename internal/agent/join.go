package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

const joinPause = 15 * time.Second

// JoinKey is the public half of the key that the machine will register with.
func (a *Agent) JoinKey() ([]byte, error) {
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return nil, err
	}
	k, err := files.EnsureKey(a.path("agent.key.new"))
	if err != nil {
		return nil, err
	}
	return files.Public(k), nil
}

// Join waits until the administrator decides. The invitation it returns is used
// by the ordinary enrolment with the same key.
func (a *Agent) Join(ctx context.Context, code proto.JoinCode) (proto.JoinResponse, error) {
	var none proto.JoinResponse
	if _, err := a.JoinKey(); err != nil {
		return none, err
	}
	c, err := a.client(a.path("agent.key.new"), code.Trust, 30*time.Second)
	if err != nil {
		return none, err
	}
	host, _ := os.Hostname()
	hardware := a.HardwareID
	if hardware == "" {
		hardware = Hardware()
	}
	req := proto.JoinRequest{V: proto.Version, Code: code.Code, Secret: code.Secret, Hostname: host, Hardware: hardware, OS: monitor.OSName()}
	said := ""
	say := func(s string) {
		if s != said {
			log.Print(s)
			said = s
		}
	}
	for {
		for _, addr := range code.Trust.Addrs {
			var res proto.JoinResponse
			if err := post(ctx, c, addr, "/v1/join", req, &res); err != nil {
				say(fmt.Sprintf("%s: %v", addr, err))
				continue
			}
			switch res.State {
			case proto.JoinApproved:
				return res, CheckJoined(code, res)
			case proto.JoinRejected:
				return none, errors.New("администраторът отказа тази машина")
			}
			say("управлението е намерено, чака се одобрение от администратора")
			break
		}
		if !sleep(ctx, joinPause) {
			return none, ctx.Err()
		}
	}
}

// Enrolled tells whether the agent in this directory has finished with this
// invitation. The directory belongs to a less privileged user.
func Enrolled(dir string, invite proto.Invite) bool {
	data, err := files.ReadForeign(filepath.Join(dir, "state.json"), 8<<20)
	var st State
	return err == nil && json.Unmarshal(data, &st) == nil && st.Machine == invite.Machine && st.Invite == inviteID(invite)
}

// CheckJoined refuses an invitation from anyone but the author of the code. The
// hub relays the answer and must not be able to introduce its own keys.
func CheckJoined(code proto.JoinCode, res proto.JoinResponse) error {
	invite, err := proto.ParseInvite(res.Invite)
	if err != nil {
		return err
	}
	if !invite.Trust.SameKeys(code.Trust) {
		return errors.New("одобрението носи други ключове, поискайте нов код за присъединяване")
	}
	if res.Address == "" && res.Credential == "" {
		return nil
	}
	ip, err := netip.ParseAddr(res.Address)
	secret, bad := base64.StdEncoding.DecodeString(res.Credential)
	if err != nil || !ip.Is4() || bad != nil || len(secret) != 32 {
		return errors.New("неразбираем достъп до служебната мрежа")
	}
	return nil
}
