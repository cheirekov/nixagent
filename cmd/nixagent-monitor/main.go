// nixagent-monitor writes one sample to the connected systemd socket.
package main

import (
	"context"
	"encoding/json"
	"log"
	"os"

	"github.com/cheirekov/nixagent/internal/monitor"
)

func main() {
	if os.Geteuid() == 0 {
		log.Fatal("мониторът изисква непривилегирован потребител")
	}
	if err := json.NewEncoder(os.Stdout).Encode(monitor.Collect(context.Background(), false)); err != nil {
		log.Fatal(err)
	}
}
