package monitor

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestReadRelay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	data, _ := json.Marshal(proto.RelayStatus{V: 1, Started: 10, Checked: 20, TCP: 1, WSS: 2})
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(string(data))
	if v, err := ReadRelay(path); err != nil || v.TCP != 1 || v.WSS != 2 {
		t.Fatal(v, err)
	}
	var rx uint64
	report := proto.RelayStatus{V: 1, Started: 10, Checked: 20, RxBytes: &rx, Partial: true}
	partial, _ := json.Marshal(report)
	write(string(partial))
	if v, err := ReadRelay(path); err != nil || v.TxBytes != nil || v.RxBytes == nil || !v.Partial {
		t.Fatal("partial report", v, err)
	}
	for _, bad := range []string{"{}", string(data) + "{}", strings.Repeat(" ", 1025) + string(data), strings.Replace(string(data), "{", "{\"x\":1,", 1), strings.Replace(string(data), "{", "{\"v\":1,", 1), strings.Replace(string(data), "\"tcp\":1", "\"tcp\":65536", 1), strings.Replace(string(data), "\"wss\":2", "\"wss\":-1", 1)} {
		write(bad)
		if _, err := ReadRelay(path); err == nil {
			t.Fatal("accepted invalid sample")
		}
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRelay(path + ".link"); err == nil {
		t.Fatal("accepted link")
	}
}

func TestRelaySockets(t *testing.T) {
	table := `0: 00000000:AE0C 0100007F:AE0D 01 0 0 0 0 0 99
1: 00000000:AE0C 0100007F:AE0D 0A 0 0 0 0 0 99
2: 00000000:AE0C 0100007F:AE0D 01 0 0 0 0 0 101
3: 00000000000000000000000001000000:AE0D 00000000000000000000000001000000:AE0C 01 0 0 0 0 0 100`
	items := relaySockets(bufio.NewScanner(strings.NewReader(table)), map[string]bool{"99": true, "100": true})
	if len(items) != 2 || items[0].Port != 44556 || items[0].Remote.String() != "127.0.0.1:44557" || items[1].Remote.String() != "[::1]:44556" {
		t.Fatal(items)
	}
}

func TestSocketInodesMultipleBatches(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 8200; i++ {
		name := strconv.Itoa(i)
		if err := os.Symlink("socket:["+name+"]", filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if inodes, ok := socketInodes(dir); !ok || len(inodes) != 8200 {
		t.Fatalf("got %d sockets, complete=%t", len(inodes), ok)
	}
}
