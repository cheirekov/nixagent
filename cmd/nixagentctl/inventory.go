package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/cheirekov/nixagent/internal/hub"
)

func (a app) inventory(name string, asJSON bool) error {
	m, err := a.store.Find(name)
	if err != nil {
		return err
	}
	v, err := a.store.Inventory(m.ID)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("няма получен опис за тази машина")
	}
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	return printInventory(os.Stdout, v)
}

func printInventory(w io.Writer, v hub.InventoryView) error {
	i := v.Inventory
	fmt.Fprintln(w, "Опис от", v.Seen.Local().Format("02.01.2006 15:04"))
	for _, part := range i.Unavailable {
		label := map[string]string{"network": "мрежа", "services": "услуги", "packages": "пакети"}[part]
		fmt.Fprintln(w, "Липсват данни за", label)
	}
	n := i.Network
	fmt.Fprintln(w, "DNS:", strings.Join(n.DNS, ", "))
	fmt.Fprintln(w, "Връзки за среща:", strings.Join(n.Meeting, ", "))
	t := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	heading := func(title string) {
		t.Flush()
		fmt.Fprintln(t, "\n"+title)
	}
	yes := func(on bool) string {
		if on {
			return "да"
		}
		return "не"
	}
	heading("Интерфейс\tВид\tВключен\tMTU\tMAC\tАдреси")
	for _, x := range n.Interfaces {
		fmt.Fprintf(t, "%s\t%s\t%s\t%d\t%s\t%s\n", x.Name, x.Kind, yes(x.Up), x.MTU, x.MAC, strings.Join(x.Addrs, ", "))
	}
	heading("Маршрут\tШлюз\tИнтерфейс\tМетрика")
	for _, x := range n.Routes {
		fmt.Fprintf(t, "%s\t%s\t%s\t%d\n", x.Dest, x.Gateway, x.Interface, x.Metric)
	}
	heading("VPN\tВид\tИнтерфейс\tУслуга\tРаботи")
	for _, x := range n.VPNs {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", x.Name, x.Kind, x.Interface, x.Service, yes(x.Active))
	}
	heading("Протокол\tАдрес\tПорт\tУслуга\tПотребител")
	for _, x := range n.Listeners {
		fmt.Fprintf(t, "%s\t%s\t%d\t%s\t%s\n", x.Proto, x.Addr, x.Port, x.Service, x.User)
	}
	heading("Услуга\tСъстояние\tПри старт\tПотребител\tРестарт\tБрой\tОписание")
	for _, x := range i.Services {
		fmt.Fprintf(t, "%s\t%s/%s\t%s\t%s\t%s\t%d\t%s\n", x.Name, x.Active, x.Sub, x.Enabled, x.User, x.Restart, x.Restarts, x.Description)
	}
	heading("Пакет\tВерсия")
	for _, x := range i.Packages {
		fmt.Fprintf(t, "%s\t%s\n", x.Name, x.Version)
	}
	return t.Flush()
}
