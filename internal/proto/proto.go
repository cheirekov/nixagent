// Package proto defines the versioned messages shared by agents and the hub.
// Signed documents are decoded strictly: an agent refuses a field it does not
// understand instead of silently ignoring a new restriction.
package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const Version = 1

// Signature domains keep a signature for one document type from being valid for another.
const (
	DomainRelease = "nixagent/release/v1"
	DomainOrder   = "nixagent/order/v1"
	DomainNotice  = "nixagent/notice/v1"
	DomainTrust   = "nixagent/trust/v1"
	DomainSession = "nixagent/session/v1"
)

const (
	KindNixOS = "nixos"
	KindHome  = "home-manager"
)

const (
	ActionStage  = "stage"
	ActionApply  = "apply"
	ActionConfig = "config"
	// ActionProcesses streams the busiest processes for a minute.
	ActionProcesses = "processes"
	// ActionConnections streams the TCP connections for a minute. The machine's
	// own configuration has to allow it.
	ActionConnections = "connections"
	// ActionSession opens a support session until the order expires. The
	// machine's own configuration has to allow it.
	ActionSession = "session"
)

// Result states.
const (
	StatusOK       = "ok"
	StatusFailed   = "failed"
	StatusRejected = "rejected"
)

type Envelope struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

func message(domain string, payload []byte) []byte {
	return append([]byte(domain+"\x00"), payload...)
}

func Sign(domain string, key ed25519.PrivateKey, doc any) (Envelope, error) {
	payload, err := json.Marshal(doc)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Payload: payload, Sig: ed25519.Sign(key, message(domain, payload))}, nil
}

func Open(domain string, pub []byte, env Envelope, doc any) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("липсва доверен ключ")
	}
	if !ed25519.Verify(pub, message(domain, env.Payload), env.Sig) {
		return errors.New("невалиден подпис")
	}
	return DecodeStrict(env.Payload, doc)
}

func DecodeStrict(data []byte, doc any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(doc); err != nil {
		return fmt.Errorf("неразбираем документ, може би агентът е по-стар: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("излишни данни след документа")
	}
	return nil
}

// Trust is the full set of keys and addresses an agent believes. Only the
// recovery key can replace it.
type Trust struct {
	V        int      `json:"v"`
	Seq      uint64   `json:"seq"`
	Addrs    []string `json:"addrs"`
	Hub      []byte   `json:"hub"`
	Release  []byte   `json:"release"`
	Operator []byte   `json:"operator"`
	Recovery []byte   `json:"recovery"`
}

func (t Trust) Validate() error {
	if t.V != Version {
		return fmt.Errorf("неподдържана версия на доверието: %d", t.V)
	}
	for _, k := range [][]byte{t.Hub, t.Release, t.Operator, t.Recovery} {
		if len(k) != ed25519.PublicKeySize {
			return errors.New("непълен набор от ключове")
		}
	}
	if len(t.Addrs) == 0 {
		return errors.New("няма адрес на управлението")
	}
	return nil
}

// Release authorizes one exact closure for one machine.
type Release struct {
	V        int       `json:"v"`
	Machine  string    `json:"machine"`
	Project  string    `json:"project"`
	Seq      uint64    `json:"seq"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	Kind     string    `json:"kind"`
	Path     string    `json:"path"`
	Digest   string    `json:"digest"`
	Hostname string    `json:"hostname"`
	Revision string    `json:"revision"`
	Note     string    `json:"note"`
}

// Order asks a machine to do something now. It never carries a command.
type Order struct {
	V       int       `json:"v"`
	Machine string    `json:"machine"`
	Project string    `json:"project"`
	Seq     uint64    `json:"seq"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Action  string    `json:"action"`
	Release uint64    `json:"release"`
	// Base is the system the administrator expects to replace. A machine that
	// was changed in the meantime refuses the order.
	Base string `json:"base"`
}

type Task struct {
	Seq     uint64    `json:"seq"`
	Order   Envelope  `json:"order"`
	Release *Envelope `json:"release,omitempty"`
}

type Result struct {
	Seq     uint64          `json:"seq"`
	Action  string          `json:"action"`
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Time    time.Time       `json:"time"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type Disk struct {
	Mount string `json:"mount"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}

type Report struct {
	Time          time.Time `json:"time"`
	AgentVersion  string    `json:"agent_version"`
	Capabilities  []string  `json:"capabilities"`
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	Kernel        string    `json:"kernel"`
	System        string    `json:"system"`
	Revision      string    `json:"revision"`
	Staged        string    `json:"staged"`
	StagedRelease uint64    `json:"staged_release"`
	RebootNeeded  bool      `json:"reboot_needed"`
	Measurements
	// Relay is present when a meeting node runs on the same machine.
	// Traffic is missing when no real network card is visible, as in a container.
	Traffic            *Traffic     `json:"traffic,omitempty"`
	Relay              *RelayStatus `json:"relay,omitempty"`
	MonitorUnavailable bool         `json:"monitor_unavailable,omitempty"`
	Activity           string       `json:"activity"`
}

// Measurements is the complete output permitted from the unprivileged monitor.
// System identity, update state and capabilities belong to the agent.
type Measurements struct {
	Uptime       uint64  `json:"uptime"`
	CPUs         int     `json:"cpus"`
	Load1        float64 `json:"load1"`
	MemTotal     uint64  `json:"mem_total"`
	MemAvailable uint64  `json:"mem_available"`
	SwapTotal    uint64  `json:"swap_total"`
	SwapFree     uint64  `json:"swap_free"`
	Disks        []Disk  `json:"disks"`
	TempC        float64 `json:"temp_c"`
	// FailedUnits is null when systemctl could not answer, [] on success with no failures.
	FailedUnits []string `json:"failed_units"`
}

// Process carries only the short name of a program, never its arguments.
type Process struct {
	PID    int     `json:"pid"`
	User   string  `json:"user"`
	State  string  `json:"state"`
	CPU    float64 `json:"cpu"`
	Memory uint64  `json:"memory"`
	Name   string  `json:"name"`
}

// NetCounter is one interface since it was created. The speed is in bytes per second.
type NetCounter struct {
	Name   string  `json:"name"`
	Rx     uint64  `json:"rx"`
	Tx     uint64  `json:"tx"`
	RxRate float64 `json:"rx_rate"`
	TxRate float64 `json:"tx_rate"`
}

// Traffic is the sum of the network cards since boot.
type Traffic struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
	// Cards are the names in the sum. Another set starts a new count.
	Cards []string `json:"cards"`
}

// Connection joins the TCP connections between one service and one remote side.
// Port belongs to the side that accepted them.
type Connection struct {
	In      bool    `json:"in"`
	Remote  string  `json:"remote"`
	Port    int     `json:"port"`
	Service string  `json:"service"`
	User    string  `json:"user"`
	Count   int     `json:"count"`
	Rx      uint64  `json:"rx"`
	Tx      uint64  `json:"tx"`
	RxRate  float64 `json:"rx_rate"`
	TxRate  float64 `json:"tx_rate"`
}

// ProcessSample answers either ActionProcesses or ActionConnections.
type ProcessSample struct {
	// Partial says that the machine has more sockets than one sample reads.
	Partial     bool         `json:"partial,omitempty"`
	Connections []Connection `json:"connections,omitempty"`
	Interfaces  []NetCounter `json:"interfaces,omitempty"`

	Time         time.Time `json:"time"`
	Total        int       `json:"total"`
	Load1        float64   `json:"load1"`
	MemTotal     uint64    `json:"mem_total"`
	MemAvailable uint64    `json:"mem_available"`
	Processes    []Process `json:"processes"`
}

type ProcessRequest struct {
	V      int           `json:"v"`
	Seq    uint64        `json:"seq"`
	Sample ProcessSample `json:"sample"`
}

type ProcessResponse struct {
	V    int  `json:"v"`
	Stop bool `json:"stop"`
}

type PollRequest struct {
	InventoryHash string   `json:"inventory_hash,omitempty"`
	NoticeSeq     *uint64  `json:"notice_seq,omitempty"`
	V             int      `json:"v"`
	TrustSeq      uint64   `json:"trust_seq"`
	LastOrder     uint64   `json:"last_order"`
	Wait          int      `json:"wait"`
	Report        Report   `json:"report"`
	Results       []Result `json:"results"`
}

type PollResponse struct {
	WantInventory bool      `json:"want_inventory,omitempty"`
	Carrier       *Carrier  `json:"carrier,omitempty"`
	V             int       `json:"v"`
	Time          time.Time `json:"time"`
	Tasks         []Task    `json:"tasks"`
	Acked         []uint64  `json:"acked"`
	Trust         *Envelope `json:"trust,omitempty"`
}

type EnrollRequest struct {
	V        int    `json:"v"`
	Machine  string `json:"machine"`
	Secret   string `json:"secret"`
	Hardware string `json:"hardware"`
	Hostname string `json:"hostname"`
}

type EnrollResponse struct {
	V    int       `json:"v"`
	Time time.Time `json:"time"`
}

// Invite is handed to a machine once, over a channel the administrator trusts.
type Invite struct {
	V          int    `json:"v"`
	Machine    string `json:"machine"`
	Name       string `json:"name"`
	Project    string `json:"project"`
	Secret     string `json:"secret"`
	Trust      Trust  `json:"trust"`
	MinOrder   uint64 `json:"min_order"`
	MinRelease uint64 `json:"min_release"`
}

const invitePrefix = "nixagent1."

func (i Invite) Encode() (string, error) {
	data, err := json.Marshal(i)
	if err != nil {
		return "", err
	}
	return invitePrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func ParseInvite(s string) (Invite, error) {
	var i Invite
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, invitePrefix) {
		return i, errors.New("това не е покана за nixagent")
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, invitePrefix))
	if err != nil {
		return i, errors.New("поканата е непълна или повредена")
	}
	if err := DecodeStrict(data, &i); err != nil {
		return i, err
	}
	if i.V != Version || i.Machine == "" || i.Secret == "" {
		return i, errors.New("неподдържана покана")
	}
	return i, i.Trust.Validate()
}

var storePath = regexp.MustCompile(`^/nix/store/[0-9a-df-np-sv-z]{32}-[0-9A-Za-z+._?=-]+$`)

func ValidStorePath(p string) bool {
	return storePath.MatchString(p) && !strings.HasSuffix(p, ".drv")
}

func NewID() string {
	b := random(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func NewSecret() string { return base64.RawURLEncoding.EncodeToString(random(32)) }

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
