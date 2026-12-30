package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/agent"
	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func sayCheck(a *agent.Agent) error {
	key, err := a.JoinKey()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Код за сверка:", proto.JoinCheck(key))
	return nil
}

// access is what the network service reads: the code it came from, the address
// and the credential of this machine, one per line.
func saveAccess(dir, code, address, credential string) error {
	return files.Write(filepath.Join(dir, "access"), []byte(code+"\n"+address+"\n"+credential+"\n"))
}

func restart(ctx context.Context, unit string) error {
	if unit == "" {
		return nil
	}
	return exec.CommandContext(ctx, "systemctl", "restart", unit).Run()
}

// approval is what root keeps from the hub's answer until the end of the enrolment.
type approval struct {
	Code     string             `json:"code"`
	Response proto.JoinResponse `json:"response"`
}

// joinAsRoot moves the waiting machine through shared network access, approval,
// own access and enrolment. Every step can be repeated after an interruption.
// Only the agent's user talks to the hub.
func joinAsRoot(ctx context.Context, a *agent.Agent, code proto.JoinCode, u *syscall.Credential, dir, unit string) error {
	pending := filepath.Join(executorDir, "join.json")
	if _, err := os.Stat(filepath.Join(executorDir, "state.json")); err == nil {
		return errors.New("машината вече е регистрирана")
	}
	network := dir != "" && code.Network != nil
	var done approval
	if err := files.ReadJSON(pending, &done); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A new code must not start over a machine that the hub has already accepted.
	saved, err := proto.ParseInvite(done.Response.Invite)
	if done.Code != code.Code && (err != nil || !agent.Enrolled(a.Dir, saved)) {
		res, err := waitForApproval(ctx, a, code, u, dir, unit, network)
		if err != nil {
			return err
		}
		done = approval{code.Code, res}
		// Root repeats the check, because the answer passed through the agent's user.
		if err := agent.CheckJoined(code, res); err != nil {
			return err
		}
		if err := files.WriteJSON(pending, done); err != nil {
			return err
		}
	}
	invite, err := proto.ParseInvite(done.Response.Invite)
	if err != nil {
		return err
	}
	if network && done.Response.Credential != "" {
		if err := saveAccess(dir, done.Code, done.Response.Address, done.Response.Credential); err != nil {
			return err
		}
		if err := restart(ctx, unit); err != nil {
			return fmt.Errorf("служебната мрежа: %w", err)
		}
	}
	// The network needs a moment with its new credential, on both sides.
	for deadline := time.Now().Add(2 * time.Minute); ; {
		if agent.Enrolled(a.Dir, invite) {
			// The hub has accepted the machine and the agent may already work.
			// Only root's own copy of the keys was missing.
			var commit func() error
			if commit, _, err = (&agent.Agent{Dir: executorDir}).Anchor(invite); err == nil {
				err = commit()
			}
		} else {
			err = enrollAsRoot(ctx, a, invite, u)
		}
		if err == nil {
			return os.Remove(pending)
		}
		if time.Now().After(deadline) && agent.Enrolled(a.Dir, invite) {
			return err
		}
		if time.Now().After(deadline) {
			// The approval may have ended. The hub is asked again with the same key.
			return errors.Join(err, os.Remove(pending))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func waitForApproval(ctx context.Context, a *agent.Agent, code proto.JoinCode, u *syscall.Credential, dir, unit string, network bool) (proto.JoinResponse, error) {
	var res proto.JoinResponse
	token, err := code.Encode()
	if err != nil {
		return res, err
	}
	if network {
		old, _ := os.ReadFile(filepath.Join(dir, "access"))
		if !strings.HasPrefix(string(old), code.Code+"\n") {
			// Registered machines never get addresses from this range.
			address := fmt.Sprintf("10.199.%d.%d", 254+rand.Intn(2), 1+rand.Intn(254))
			if err := saveAccess(dir, code.Code, address, code.Network.Credential); err != nil {
				return res, err
			}
		}
		// Also after an interruption between the file and the restart.
		if err := restart(ctx, unit); err != nil {
			return res, fmt.Errorf("служебната мрежа: %w", err)
		}
	}
	if err := asAgent(ctx, u, nil, "join-check", "--dir", a.Dir); err != nil {
		return res, err
	}
	var out bytes.Buffer
	if err := asAgentTo(ctx, u, []byte(token), &out, "join-wait", "--dir", a.Dir, "--hardware", agent.Hardware()); err != nil {
		return res, err
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		return res, err
	}
	return res, agent.CheckJoined(code, res)
}
