package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/cheirekov/nixagent/internal/agent"
	"github.com/cheirekov/nixagent/internal/proto"
)

const executorDir = "/var/lib/nixagent-executor"

// agentUser is set when root runs a command on a machine where the NixOS module
// gives the agent its own user. Root must not touch files in that directory.
func agentUser(kind string) *syscall.Credential {
	if os.Geteuid() != 0 || kind != proto.KindNixOS {
		return nil
	}
	u, err := user.Lookup("nixagent")
	if err != nil {
		return nil
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return nil
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}

// asAgent repeats the command without root.
func asAgent(ctx context.Context, u *syscall.Credential, input []byte, args ...string) error {
	return asAgentTo(ctx, u, input, os.Stdout, args...)
}

func asAgentTo(ctx context.Context, u *syscall.Credential, input []byte, out io.Writer, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, self, append(args, "--kind", proto.KindNixOS)...)
	cmd.Dir, cmd.Env = "/", []string{"HOME=/", "PATH=" + os.Getenv("PATH")}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(input), out, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: u}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s от името на nixagent: %w", args[0], err)
	}
	return nil
}

// enrollAsRoot gives the executor its own copy of the keys from the invitation.
// The agent registers without root and never writes that copy.
func enrollAsRoot(ctx context.Context, a *agent.Agent, invite proto.Invite, u *syscall.Credential) error {
	token, err := invite.Encode()
	if err != nil {
		return err
	}
	commit, undo, err := (&agent.Agent{Dir: executorDir}).Anchor(invite)
	if err != nil {
		return fmt.Errorf("ключовете на изпълнителя: %w", err)
	}
	args := []string{"enroll", "--dir", a.Dir, "--hardware", agent.Hardware()}
	// Without its own state the executor may have been cut off after the hub
	// accepted this same invitation.
	if _, err := os.Stat(filepath.Join(executorDir, "state.json")); errors.Is(err, os.ErrNotExist) {
		args = append(args, "--resume")
	}
	if err := asAgent(ctx, u, []byte(token), args...); err != nil {
		undo()
		return err
	}
	return commit()
}

// trustAsRoot tells the executor first. It does not depend on the agent for that.
func trustAsRoot(ctx context.Context, a *agent.Agent, data []byte, u *syscall.Credential) error {
	var env proto.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	if err := (&agent.Agent{Dir: executorDir}).ImportTrust(env); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("изпълнителят: %w", err)
	}
	return asAgent(ctx, u, data, "trust", "--dir", a.Dir)
}
