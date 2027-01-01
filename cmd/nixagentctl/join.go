package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/monitor"
)

// full adds the client given separately to a short name.
func full(name, tenant string) string {
	if tenant == "" || name == "" || strings.Contains(name, "/") {
		return name
	}
	return tenant + "/" + name
}

// fresh protects a working machine. A new invitation takes away its network
// access at once, also when only the name was meant for another machine.
func (a app) fresh(name string, reinstall bool) error {
	tenant, short, err := hub.ParseRef(name)
	if err != nil {
		return err
	}
	all, err := a.store.Machines()
	if err != nil {
		return err
	}
	for _, m := range all {
		if m.Tenant == tenant && m.Name == short && m.InviteHash != "" && len(m.InviteKey) > 0 && time.Now().Before(m.InviteExpires) && !reinstall {
			return fmt.Errorf("%s (%s) е одобрена и довършва регистрацията, нова покана ще я спре, при нужда добавете --reinstall", m.Ref(), m.Short())
		}
		if m.Tenant == tenant && m.Name == short && len(m.Key) > 0 && !reinstall {
			return fmt.Errorf("%s (%s) вече е регистрирана, при преинсталация добавете --reinstall, за друга машина изберете друго име или клиент", m.Ref(), m.Short())
		}
	}
	return nil
}

func (a app) joinCode(tenant, project, mode, out string, max int, valid time.Duration) error {
	// A missing notice stops this before the registry has a code that nobody got.
	var p hub.Profile
	if out != "" {
		var err error
		if p, err = a.store.JoinProfile(mode, a.keys); err != nil {
			return err
		}
	}
	token, c, err := a.store.NewJoinCode(tenant, project, a.keys, max, valid)
	if err != nil {
		return err
	}
	who := "без клиент"
	if c.Tenant != "" {
		who = "за клиент " + c.Tenant
	}
	fmt.Fprintf(os.Stderr, "Код %s %s, до %d машини, важи до %s. Всяка чака вашето одобрение, вижте nixagentctl pending.\n",
		c.ID, who, c.Max, c.Expires.Local().Format("02.01.2006 15:04"))
	if out == "" {
		fmt.Println(token)
		return nil
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := files.WriteMode(filepath.Join(out, hub.ProfileFile), append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s е публичен и е един за всички. %s е тайна, пазете я извън Nix store.\n", hub.ProfileFile, "nixagent-join")
	return files.Write(filepath.Join(out, "nixagent-join"), []byte(token+"\n"))
}

func (a app) pending(asJSON bool) error {
	all, err := a.store.Waiting()
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(all)
	}
	if len(all) == 0 {
		fmt.Println("Няма чакащи машини.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "КОД ЗА СВЕРКА\tКЛИЕНТ\tHOSTNAME\tСИСТЕМА\tПОСЛЕДНО")
	for _, j := range all {
		tenant := j.Tenant
		if tenant == "" {
			tenant = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\tпреди %s\n", j.Check, tenant, monitor.Printable(j.Hostname), monitor.Printable(j.OS), hub.Ago(time.Since(j.Seen)))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, j := range all {
		if j.Twin != "" {
			fmt.Printf("! %s: същият хардуер вече е регистриран като %s\n", j.Check, j.Twin)
		}
	}
	fmt.Println("\nСравнете кода с този на машината, после nixagentctl approve КОД [--name ИМЕ] или reject КОД.")
	return nil
}

func (a app) approve(check, name string, reinstall bool) error {
	m, err := a.store.Approve(check, name, a.keys, reinstall)
	if err != nil {
		return err
	}
	fmt.Printf("%s е одобрена, проект %s, ID %s. Машината ще довърши регистрацията сама до минута.\n", m.Ref(), m.Project, m.ID)
	return nil
}

func (a app) move(name, to string) error {
	if to == "" {
		return errors.New("посочете новото име, например nixagentctl move office --to acme/office")
	}
	m, err := a.store.Move(a.keys, name, to)
	if err != nil {
		return err
	}
	fmt.Printf("Машината %s вече се казва %s. На нея самата нищо не се променя.\n", m.ID, m.Ref())
	return nil
}
