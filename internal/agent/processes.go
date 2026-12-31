package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Variables only so that tests need not wait a minute.
var (
	watchTime  = time.Minute
	watchPause = 3 * time.Second
)

// watchProcesses sends samples until the signed order expires, at most for one
// minute. Without an order nothing of this runs. Any other waiting task, such as
// an update, ends it early.
func (a *Agent) watchProcesses(ctx context.Context, o proto.Order) (string, error) {
	trust := a.trust()
	c, err := a.client(a.path("agent.key"), trust, 10*time.Second)
	if err != nil {
		return "", err
	}
	defer c.CloseIdleConnections()
	a.mu.Lock()
	left := time.Until(o.Expires.Add(-*a.clockOffset))
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, min(left, watchTime))
	defer cancel()
	var p monitor.Processes
	sample := func() (proto.ProcessSample, error) { return p.Sample(), nil }
	if o.Action == proto.ActionConnections {
		var c monitor.Connections
		sample = c.Sample
	}
	if _, err := sample(); err != nil {
		return "", err
	}
	pause, sent := min(time.Second, watchPause), 0
	var last error
	for sleep(ctx, pause) {
		pause = watchPause
		a.mu.Lock()
		addr, waiting := trust.Addrs[a.addr%len(trust.Addrs)], len(a.state.Queue) > 1
		a.mu.Unlock()
		if waiting {
			break
		}
		now, err := sample()
		if err != nil {
			last = err
			continue
		}
		var res proto.ProcessResponse
		if err := post(ctx, c, addr, "/v1/processes", proto.ProcessRequest{V: proto.Version, Seq: o.Seq, Sample: now}, &res); err != nil {
			last = err
			continue
		}
		sent++
		if res.Stop {
			break
		}
	}
	if sent == 0 && last != nil {
		return "", last
	}
	return fmt.Sprintf("изпратени проби: %d", sent), nil
}
