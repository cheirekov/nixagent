package hub

import (
	"context"
	"io"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

// Registry is everything an administrator may ask of the registry. Store answers
// from a directory and Remote from a process on another machine. Nothing here
// returns the hub's private key, the secret of the service network, or the
// credential or invitation of a machine.
type Registry interface {
	Trust() (StoredTrust, error)
	HubKey() ([]byte, error)
	Machines() ([]Machine, error)
	Find(ref string) (Machine, error)
	Views() ([]View, error)
	View(ref string) (View, error)
	Inventory(id string) (InventoryView, error)
	Releases(id string) ([]proto.Release, error)
	StoredRelease(id string, seq uint64) (StoredRelease, error)
	Result(id string, seq uint64) (proto.Result, error)
	Results(id string, limit int) ([]proto.Result, error)
	Relays() ([]Relay, error)
	Carrier() (*proto.Carrier, error)
	Meeting() (*Meeting, error)
	Waiting() ([]Joining, error)

	PutTrust(env proto.Envelope) error
	PutRelease(env proto.Envelope) error
	PutOrder(env proto.Envelope) error
	PutNotice(c proto.Carrier) error

	ClaimMachine(ref, project string) (Machine, error)
	PutInvite(m Machine, trust uint64, hash string, expires time.Time) (Machine, error)
	PutNetworkKey(id, invite, pubkey string) error
	PutJoinCode(c JoinCode, trust uint64, network, pubkey string) error
	StartApproval(check, ref string, reinstall bool) (Approval, error)
	PutApproval(check, ref string, reinstall bool, trust uint64, token string) (Machine, error)
	Reject(check string) error
	Rename(id, to string) (Machine, error)
	Revoke(ref string) error
	SetMeeting(peers []string) (*Meeting, error)
	AddRelayForMachine(name string, addresses []string, note, ref string) error
	RemoveRelay(name string, force bool) error

	// Sample is nil until the machine has sent the first one.
	Sample(id string, seq uint64) (*ProcessView, error)
	StopProcesses(id string, seq uint64) error

	// OpenSession stores a signed session and returns the connection to the machine.
	OpenSession(ctx context.Context, env proto.Envelope) (io.ReadWriteCloser, error)
}

// Admin is the administrator's half, on the machine that holds the keys.
type Admin struct{ Registry }

// Meeting is the public part of the service network.
type Meeting struct {
	Name  string   `json:"name"`
	Peers []string `json:"peers"`
}

func (n *Network) meeting() *Meeting {
	if n == nil {
		return nil
	}
	return &Meeting{Name: n.Name, Peers: n.Peers}
}

func (s Store) Meeting() (*Meeting, error) {
	n, err := s.Network()
	if err != nil {
		return nil, err
	}
	return n.meeting(), nil
}

// SetMeeting creates the service network or changes its meeting addresses.
func (s Store) SetMeeting(peers []string) (*Meeting, error) {
	n, err := s.SetNetwork(peers)
	if err != nil {
		return nil, err
	}
	return n.meeting(), nil
}

// Views shows all machines by the clock of the registry, which also stamped the
// reports.
func (s Store) Views() ([]View, error) { return s.Overview(time.Now()) }

func (s Store) View(ref string) (View, error) {
	m, err := s.Find(ref)
	if err != nil {
		return View{}, err
	}
	t, err := s.Trust()
	if err != nil {
		return View{}, err
	}
	return s.view(m, t.Trust.Seq, time.Now())
}

func (s Store) Sample(id string, seq uint64) (*ProcessView, error) {
	if v, ok := s.Processes(id, seq); ok {
		return &v, nil
	}
	return nil, nil
}
