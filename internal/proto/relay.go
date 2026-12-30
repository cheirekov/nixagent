package proto

import "time"

// RelayStatus counts all traffic of the service, including probes and control
// packets. Missing counters mean the kernel does not provide IP accounting.
type RelayStatus struct {
	Partial   bool    `json:"partial,omitempty"`
	V         int     `json:"v"`
	Started   int64   `json:"started"`
	Checked   int64   `json:"checked"`
	Memory    uint64  `json:"memory"`
	TCP       int     `json:"tcp"`
	WSS       int     `json:"wss"`
	RxBytes   *uint64 `json:"rx_bytes,omitempty"`
	TxBytes   *uint64 `json:"tx_bytes,omitempty"`
	RxPackets *uint64 `json:"rx_packets,omitempty"`
	TxPackets *uint64 `json:"tx_packets,omitempty"`
}

// Valid checks both local samples and remote reports. Each counter can be
// independently unavailable on the sampling machine.
func (v RelayStatus) Valid(now time.Time) bool {
	if v.V != 1 || v.Started <= 0 ||
		v.Started > v.Checked || v.Checked > now.Unix()+60 ||
		v.TCP < 0 || v.WSS < 0 || v.TCP > 65535 || v.WSS > 65535 ||
		v.TCP+v.WSS > 65535 || v.Memory > 1<<50 {
		return false
	}
	for _, n := range []*uint64{v.RxBytes, v.TxBytes, v.RxPackets, v.TxPackets} {
		if n != nil && *n > 1<<62 {
			return false
		}
	}
	return true
}
