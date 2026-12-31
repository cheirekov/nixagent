package agent

import (
	"context"
	"log"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
)

// The tests run twice, with the registry in this process and in another one.
const (
	throughProcess = "NIXAGENT_TEST_THROUGH_PROCESS"
	registryDir    = "NIXAGENT_TEST_REGISTRY_DIR"
)

// testHub reaches every Registry method through the chosen registry. Only what
// the interface does not have comes from the directory, because it lies deeper.
type testHub struct {
	hub.Admin
	beside
}
type (
	beside    struct{ directory }
	directory struct{ hub.Store }
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(registryDir); dir != "" {
		if err := hub.ServeRegistry(hub.Store{Dir: dir}, os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func open(t *testing.T, s hub.Store) testHub {
	t.Helper()
	h := testHub{hub.Admin{Registry: hub.Remember(s, s.Dir+"-keys")}, beside{directory{s}}}
	if os.Getenv(throughProcess) != "" {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), registryDir+"="+s.Dir)
		r, err := hub.StartRemote(cmd, os.Stderr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		if err := r.Open(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.Registry = hub.Remember(r, s.Dir+"-keys")
	}
	return h
}

func TestEverythingThroughProcess(t *testing.T) {
	if os.Getenv(throughProcess) != "" || testing.Short() {
		t.Skip()
	}
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), throughProcess+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}
