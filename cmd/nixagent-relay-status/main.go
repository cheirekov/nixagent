// Sample the relay from a separate systemd unit with the same unprivileged UID.
package main

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

func main() {
	if os.Geteuid() == 0 || len(os.Args) != 3 {
		log.Fatal("нужни са два порта и потребител без root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID,MemoryCurrent,ActiveEnterTimestampMonotonic,IPIngressBytes,IPEgressBytes,IPIngressPackets,IPEgressPackets", "nixagent-relay.service").Output()
	if err != nil {
		log.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(line, "=")
		fields[k] = v
	}
	pid, _ := strconv.Atoi(fields["MainPID"])
	tcp, _ := strconv.ParseUint(os.Args[1], 10, 16)
	wss, _ := strconv.ParseUint(os.Args[2], 10, 16)
	uptime, _, _ := strings.Cut(monitor.FirstLine("/proc/uptime"), " ")
	elapsed, _ := strconv.ParseFloat(uptime, 64)
	since, _ := strconv.ParseUint(fields["ActiveEnterTimestampMonotonic"], 10, 64)
	if pid <= 0 || since == 0 || elapsed <= 0 || tcp == 0 || wss == 0 || tcp == wss {
		log.Fatal("липсват данни за сървъра за среща")
	}
	status := proto.RelayStatus{V: 1, Checked: time.Now().Unix()}
	status.Started = status.Checked - int64(max(0, elapsed-float64(since)/1e6))
	counter := func(name string) *uint64 {
		n, err := strconv.ParseUint(fields[name], 10, 64)
		if err != nil || n == math.MaxUint64 {
			return nil
		}
		return &n
	}
	if m := counter("MemoryCurrent"); m != nil {
		status.Memory = *m
	}
	status.RxBytes = counter("IPIngressBytes")
	status.TxBytes = counter("IPEgressBytes")
	status.RxPackets = counter("IPIngressPackets")
	status.TxPackets = counter("IPEgressPackets")
	connections, complete := monitor.RelayConnections(pid)
	status.Partial = !complete
	for _, c := range connections {
		switch uint64(c.Port) {
		case tcp:
			status.TCP++
		case wss:
			status.WSS++
		}
	}
	data, err := json.Marshal(status)
	if err == nil {
		err = files.WriteMode(monitor.RelayFile, append(data, '\n'), 0644)
	}
	if err != nil {
		log.Fatal(err)
	}
}
