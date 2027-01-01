package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/cheirekov/nixagent/internal/agent"
	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

const usage = `nixagentctl <команда> [име] [настройки]

  init --addr АДРЕС:ПОРТ[,...]    създава управлението и ключовете
  serve                           приема агентите и показва таблото
  dashboard                       еднократен адрес за вход в таблото
  invite ИМЕ                      покана за нова или преинсталирана машина
  join-code [--tenant КЛИЕНТ] [--max N] [--out ДИРЕКТОРИЯ]   общ код за нови машини, които чакат одобрение
  pending                         машините, които чакат одобрение
  approve КОД [--name ИМЕ]        одобрява чакаща машина, reject КОД я отказва
  move ИМЕ --to КЛИЕНТ/ИМЕ        сменя клиента или името, ID-то остава
  pack ИМЕ --out ДИРЕКТОРИЯ       файлове за достъп, публичен nixagent.json и тайна за SOPS
  network --peers tcp://...       създава служебна EasyTier мрежа само за агентите
  notice [--sources ...] [--out ФАЙЛ]   подписва и публикува адресите за среща
  relay list|add|remove|install   сървъри за среща и проверка на връзката
  network-serve                   пуска нейния край при управлението
  list [--tenant КЛИЕНТ]          всички машини и аларми
  known [ID --accept|--forget]    познатите машини и разликите с регистъра, --accept без ID приема адресите за среща
  show ИМЕ                        подробности, издания и последни задачи
  inventory ИМЕ [--json]          мрежа, услуги и пакети
  link ИМЕ --flake ... | --result ...   свързва машината с нейната конфигурация
  deliver ИМЕ [--apply]           изгражда или взема готовата система, публикува и я праща
  apply ИМЕ [--release N]         прилага последното или избрано издание
  rollback ИМЕ [--release N]      връща предишно издание
  top ИМЕ [--once]                най-натоварените процеси за една минута
  connections ИМЕ [--once]        връзки по услуги и скорост за една минута, ако машината позволява
  ssh-config ИМЕ [--accept]       настройки на ssh за сервизна сесия, --accept приема сменен SSH ключ
  tunnel ИМЕ [--valid 30m]        пренася сервизната сесия, пуска се от ssh
  config ИМЕ                      изтегля конфигурацията от машината
  trust [--addr ...]              нови адреси или ключове, подписани с ключа за възстановяване
  revoke ИМЕ                      отнема достъпа на машината
  registry                        отговаря на --hub, пуска се от SSH при регистъра
  version

ИМЕ е например office, acme/office за клиента acme, или ID на машината.
Регистърът е в ~/.local/share/nixagent (NIXAGENT_DIR, --dir) или на друга машина,
например --hub ssh://nixagent-hub@hub.example.com (NIXAGENT_HUB).
Вашите ключове са в ~/.local/share/nixagent-keys (NIXAGENT_KEYS, --keys).
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		log.Fatal("nixagentctl: ", err)
	}
}

type app struct {
	ctx   context.Context
	store hub.Admin
	keys  string
}

func command(cmd string, args []string) error {
	where, keys := place{os.Getenv("NIXAGENT_DIR"), os.Getenv("NIXAGENT_HUB")}, os.Getenv("NIXAGENT_KEYS")
	if home, err := os.UserHomeDir(); err == nil {
		if where.dir == "" {
			where.dir = filepath.Join(home, ".local/share/nixagent")
		}
		if keys == "" {
			keys = filepath.Join(home, ".local/share/nixagent-keys")
		}
	}
	if cmd == "relay" {
		return relayCommand(where, keys, args)
	}
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	where.flags(fs)
	fs.StringVar(&keys, "keys", keys, "директория с ключовете на администратора")
	addr := fs.String("addr", "", "адреси за агентите, разделени със запетая")
	listen := fs.String("listen", ":7443", "адрес за агентите")
	web := fs.String("web", "127.0.0.1:7480", "адрес на таблото, празно го изключва")
	out := fs.String("out", "", "директория за достъп или файл за известието")
	mode := fs.String("mode", agent.ModeReport, "разрешено на машината: report, stage или apply")
	cacheURL := fs.String("cache-url", "", "адрес на Nix кеша, от който машината сваля")
	cacheKey := fs.String("cache-key", "", "публичен ключ на кеша")
	var sources []string
	fs.Func("sources", "източници на известия, разделени със запетая", func(value string) error {
		sources = []string{}
		if value != "" {
			sources = strings.Split(value, ",")
		}
		return nil
	})
	peers := fs.String("peers", "", "адреси за среща в служебната мрежа, разделени със запетая")
	project := fs.String("project", "default", "проект на новата машина")
	tenant := fs.String("tenant", "", "клиент, към който е машината")
	limit := fs.Int("max", 1, "колко машини могат да ползват кода за присъединяване")
	newName := fs.String("name", "", "име на одобрената машина вместо нейния hostname")
	to := fs.String("to", "", "ново име, например acme/office")
	reinstall := fs.Bool("reinstall", false, "нова покана за вече регистрирана машина, старият достъп спира")
	valid := fs.Duration("valid", 0, "срок на поканата, поръчката или изданието")
	flake := fs.String("flake", "", "flake цел, например .#nixosConfigurations.pc1")
	result := fs.String("result", "", "готов резултат, например .deployment/result-maintenance")
	kind := fs.String("kind", proto.KindNixOS, "nixos или home-manager")
	publish := fs.String("publish", "", "команда за качване в кеша, пътят се добавя накрая")
	path := fs.String("path", "", "готов път в Nix store вместо свързаната конфигурация")
	apply := fs.Bool("apply", false, "приложи веднага след свалянето")
	noPublish := fs.Bool("no-publish", false, "системата вече е в кеша")
	rename := fs.Bool("rename", false, "разреши смяна на името на машината")
	release := fs.Uint64("release", 0, "номер на издание")
	note := fs.String("note", "", "бележка към изданието")
	wait := fs.Duration("wait", 15*time.Minute, "колко да се чака резултат")
	recovery := fs.String("recovery-key", "", "файл с ключа за възстановяване")
	newHub := fs.Bool("new-hub-key", false, "потвърди умишлена смяна на ключа на управлението")
	accept := fs.Bool("accept", false, "приема това, което регистърът показва сега")
	forget := fs.Bool("forget", false, "маха машината от познатите")
	replace := fs.Bool("replace-local", false, "смени и система, която е сложена на място, извън nixagent")
	once := fs.Bool("once", false, "само една проба")
	asJSON := fs.Bool("json", false, "изход като JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("излишен аргумент %q", fs.Arg(0))
	}
	if err := where.choose(fs); err != nil {
		return err
	}
	// The servers run without the administrator's keys.
	if where.dir == "" || keys == "" && cmd != "serve" && cmd != "network-serve" && cmd != "registry" {
		return errors.New("посочете --dir и --keys")
	}
	here := hub.Store{Dir: where.dir}
	switch cmd {
	case "version":
		fmt.Println(agent.AgentVersion)
		return nil
	case "init", "serve", "network-serve", "dashboard", "registry":
		if err := where.local(cmd); err != nil {
			return err
		}
	}
	if cmd == "registry" {
		return hub.ServeRegistry(here, os.Stdin, os.Stdout)
	}
	ctx, registry, done, err := where.open()
	if err != nil {
		return err
	}
	defer done()
	a := app{ctx, hub.Admin{Registry: hub.Remember(registry, keys)}, keys}
	if cmd != "approve" && cmd != "reject" && cmd != "known" {
		name = full(name, *tenant)
	}
	need := func() error {
		if name == "" {
			return fmt.Errorf("посочете име, например nixagentctl %s pc1", cmd)
		}
		return nil
	}
	lifetime := func(d time.Duration) time.Duration {
		if *valid > 0 {
			return *valid
		}
		return d
	}

	switch cmd {
	case "init":
		addrs, err := addresses(*addr)
		if err != nil {
			return err
		}
		if err := here.Init(addrs, keys); err != nil {
			return err
		}
		fmt.Printf("Регистър: %s\nВашите ключове: %s\n\nПреместете recovery.key на флашка и направете копие на двете директории.\nБез recovery.key адресите и ключовете по машините не могат да се сменят отдалечено.\n", where.dir, keys)
		return nil
	case "notice":
		return a.notice(sources, *out)
	case "network":
		if *peers == "" {
			return errors.New("посочете --peers, например tcp://hub.example.com:11020")
		}
		n, err := a.store.SetMeeting(strings.Split(*peers, ","))
		if err != nil {
			return err
		}
		fmt.Printf("Служебна мрежа %s, адреси за среща %s.\nПуснете я с nixagentctl network-serve и отворете порт %d.\n", n.Name, strings.Join(n.Peers, ", "), hub.NetworkPort)
		t, err := a.store.SignedTrust(keys)
		if err != nil {
			return err
		}
		if !slices.Contains(t.Addrs, hub.NetworkLocal) {
			fmt.Printf("Машините още не я ползват. Добавете адреса с nixagentctl trust --addr %s\n", strings.Join(append([]string{hub.NetworkLocal}, t.Addrs...), ","))
		}
		return nil
	case "network-serve":
		bin, err := exec.LookPath("easytier-core")
		if err != nil {
			return errors.New("липсва easytier-core, ползвайте пакета hub от този flake")
		}
		_, port, err := net.SplitHostPort(*listen)
		if err != nil {
			return err
		}
		return here.ServeNetwork(ctx, bin, port)
	case "serve":
		return (&hub.Server{Store: here}).Serve(ctx, *listen, *web)
	case "dashboard":
		secret, err := here.NewLogin()
		if err != nil {
			return err
		}
		fmt.Printf("http://%s/?key=%s\n", *web, secret)
		return nil
	case "trust":
		file := *recovery
		if file == "" {
			file = filepath.Join(keys, "recovery.key")
		}
		key, err := files.ReadKey(file)
		if err != nil {
			return err
		}
		var addrs []string
		if *addr != "" {
			if addrs, err = addresses(*addr); err != nil {
				return err
			}
		}
		t, err := a.store.UpdateTrust(addrs, keys, key, *newHub)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Ново доверие %d, адреси %s. Машините го получават при следващото обаждане.\nЗа машина без връзка подайте реда долу на nixagent trust.\n", t.Trust.Seq, strings.Join(t.Trust.Addrs, ", "))
		return json.NewEncoder(os.Stdout).Encode(t.Envelope)
	case "list":
		return a.list(*tenant, *asJSON)
	case "known":
		return a.known(name, *accept, *forget)
	case "join-code":
		return a.joinCode(*tenant, *project, *mode, *out, *limit, lifetime(72*time.Hour))
	case "pending":
		return a.pending(*asJSON)
	}
	if err := need(); err != nil {
		return err
	}
	switch cmd {
	case "approve":
		return a.approve(name, *newName, *reinstall)
	case "reject":
		return a.store.Reject(name)
	case "move":
		return a.move(name, *to)
	case "invite":
		if err := a.fresh(name, *reinstall); err != nil {
			return err
		}
		token, m, err := a.store.Invite(name, *project, keys, lifetime(24*time.Hour))
		if err != nil {
			return err
		}
		if len(m.Key) > 0 {
			fmt.Fprintf(os.Stderr, "%s запазва ID %s. Старият ключ спира да важи след новата регистрация.\n", m.Ref(), m.ID)
		}
		fmt.Fprintln(os.Stderr, "Поканата е тайна, еднократна и важи до", m.InviteExpires.Local().Format("02.01.2006 15:04"))
		fmt.Println(token)
		return nil
	case "pack":
		if *out == "" {
			return errors.New("посочете --out")
		}
		if *mode != agent.ModeReport && *mode != agent.ModeStage && *mode != agent.ModeApply {
			return fmt.Errorf("непознат режим %q", *mode)
		}
		if (*cacheURL == "") != (*cacheKey == "") {
			return errors.New("--cache-url и --cache-key вървят заедно")
		}
		if err := a.fresh(name, *reinstall); err != nil {
			return err
		}
		var cache *hub.ProfileCache
		if *cacheURL != "" {
			cache = &hub.ProfileCache{URL: *cacheURL, Key: *cacheKey}
		}
		m, err := a.store.Pack(name, *project, *mode, cache, keys, *out, lifetime(24*time.Hour))
		if err != nil {
			return err
		}
		fmt.Printf("%s е публичен и влиза в конфигурацията.\n%s е тайна, еднократна е и важи до %s. Шифровайте я със SOPS и изтрийте файла.\n",
			filepath.Join(*out, hub.ProfileFile), filepath.Join(*out, hub.SecretsFile), m.InviteExpires.Local().Format("02.01.2006 15:04"))
		return nil
	case "show":
		return a.show(name)
	case "inventory":
		return a.inventory(name, *asJSON)
	case "revoke":
		return a.store.Revoke(name)
	case "link":
		if (*flake == "") == (*result == "") {
			return errors.New("посочете --flake или --result")
		}
		l := hub.Link{Kind: *kind, Flake: *flake, Publish: strings.Fields(*publish)}
		if *result != "" {
			abs, err := filepath.Abs(*result)
			if err != nil {
				return err
			}
			l.Result = abs
		}
		if l.Flake != "" {
			l.Flake = absoluteFlake(l.Flake)
		}
		return a.store.SaveLink(keys, name, l)
	case "deliver":
		return a.deliver(name, *path, *note, *apply, *noPublish, *rename, *replace, lifetime(30*24*time.Hour), *wait)
	case "apply":
		m, err := a.store.Find(name)
		if err != nil {
			return err
		}
		r, err := a.pick(m, *release)
		if err != nil {
			return err
		}
		return a.order(m.ID, proto.ActionApply, r.Seq, *replace, lifetime(24*time.Hour), *wait)
	case "rollback":
		return a.rollback(name, *release, *replace, lifetime(24*time.Hour), *wait)
	case "top":
		return a.watch(name, proto.ActionProcesses, *once)
	case "connections":
		return a.watch(name, proto.ActionConnections, *once)
	case "config":
		return a.config(name, *wait)
	case "ssh-config":
		var given []string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "dir" || f.Name == "hub" || f.Name == "keys" || f.Name == "valid" {
				given = append(given, "--"+f.Name+"="+f.Value.String())
			}
		})
		return a.sshConfig(name, given, *accept, os.Stdout)
	case "tunnel":
		return a.tunnel(name, lifetime(sessionLength), os.Stdin, os.Stdout)
	}
	return fmt.Errorf("непозната команда %q", cmd)
}

func addresses(s string) ([]string, error) {
	out := []string{}
	for _, a := range strings.Split(s, ",") {
		a = strings.TrimSpace(a)
		if h, _, err := net.SplitHostPort(a); err != nil || h == "" {
			return nil, fmt.Errorf("адресът %q трябва да е като 10.144.144.1:7443 или hub.example.com:7443", a)
		}
		out = append(out, a)
	}
	return out, nil
}

func absoluteFlake(ref string) string {
	dir, attr, _ := strings.Cut(ref, "#")
	if dir == "" || strings.HasPrefix(dir, ".") {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	}
	return dir + "#" + attr
}

func (a app) list(tenant string, asJSON bool) error {
	views, err := a.store.Views()
	if err != nil {
		return err
	}
	if tenant != "" {
		views = slices.DeleteFunc(views, func(v hub.View) bool { return v.Machine.Tenant != tenant })
	}
	if asJSON {
		out := []map[string]any{}
		for _, v := range views {
			out = append(out, map[string]any{"id": v.Machine.ID, "name": v.Machine.Name, "tenant": v.Machine.Tenant, "project": v.Machine.Project, "online": v.Online, "seen": v.Status.Seen, "alarms": v.Alarms, "report": v.Status.Report})
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "МАШИНА\tID\tВРЪЗКА\tТОВАР\tПАМЕТ СВОБОДНА\tСИСТЕМА")
	for _, v := range views {
		state, r := "няма", v.Status.Report
		if v.Online {
			state = "да"
		}
		if v.Status.Seen.IsZero() {
			fmt.Fprintf(w, "%s\t%s\t%s\t-\t-\t-\n", v.Machine.Ref(), v.Machine.Short(), state)
			continue
		}
		if r.MonitorUnavailable {
			fmt.Fprintf(w, "%s\t%s\t%s\t-\t-\t%s\n", v.Machine.Ref(), v.Machine.Short(), state, monitor.Printable(hub.Short(r.System)))
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%.2f/%d\t%s\t%s\n", v.Machine.Ref(), v.Machine.Short(), state, r.Load1, r.CPUs, hub.Bytes(r.MemAvailable), monitor.Printable(hub.Short(r.System)))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, v := range views {
		for _, alarm := range v.Alarms {
			fmt.Printf("! %s: %s\n", v.Machine.Ref(), alarm)
		}
	}
	return nil
}

func (a app) show(name string) error {
	v, err := a.store.View(name)
	if err != nil {
		return err
	}
	releases, err := a.store.Releases(v.Machine.ID)
	if err != nil {
		return err
	}
	v.Machine.InviteHash, v.Machine.UsedInvite = "", ""
	results, err := a.store.Results(v.Machine.ID, 10)
	if err != nil {
		return err
	}
	for i := range results {
		results[i].Data = nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"machine": v.Machine, "status": v.Status, "alarms": v.Alarms, "releases": releases, "results": results})
}

func (a app) key(name string) (ed25519.PrivateKey, error) {
	return files.ReadKey(filepath.Join(a.keys, name+".key"))
}

// pick returns the requested release, or the newest one.
func (a app) pick(m hub.Machine, seq uint64) (proto.Release, error) {
	key, err := a.key("release")
	if err != nil {
		return proto.Release{}, err
	}
	all, err := a.store.Releases(m.ID)
	if err != nil {
		return proto.Release{}, err
	}
	for i := len(all) - 1; i >= 0; i-- {
		r := all[i]
		if seq != 0 && r.Seq != seq {
			continue
		}
		// The registry may hide the newest release or change the readable copy.
		if last := m.NextRelease - 1; seq == 0 && r.Seq != last {
			return r, fmt.Errorf("последното подписано издание е %d, а регистърът показва до %d. Ако искате него, добавете --release %d", last, r.Seq, r.Seq)
		}
		r, err := a.store.SignedRelease(m.ID, r.Seq, files.Public(key))
		if err == nil {
			fmt.Fprintf(os.Stderr, "Издание %d: %s\n", r.Seq, hub.Short(r.Path))
		}
		return r, err
	}
	return proto.Release{}, errors.New("няма подходящо издание")
}

func (a app) command(argv ...string) (string, error) {
	cmd := exec.CommandContext(a.ctx, argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w", argv[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (a app) deliver(name, path, note string, apply, noPublish, rename, replace bool, valid, wait time.Duration) error {
	m, err := a.store.Find(name)
	if err != nil {
		return err
	}
	key, err := a.key("release")
	if err != nil {
		return err
	}
	link, err := a.store.LoadLink(a.keys, m)
	if err != nil {
		return err
	}
	if apply {
		if _, err := a.base(m, replace); err != nil {
			return err
		}
	}
	kind := link.Kind
	if kind == "" {
		kind = proto.KindNixOS
	}
	switch {
	case path != "":
	case link.Result != "":
		path = link.Result
	case link.Flake != "":
		target := link.Flake
		if kind == proto.KindNixOS && !strings.HasSuffix(target, ".toplevel") {
			target += ".config.system.build.toplevel"
		}
		if kind == proto.KindHome && !strings.HasSuffix(target, ".activationPackage") {
			target += ".activationPackage"
		}
		fmt.Fprintln(os.Stderr, "Изграждам", target)
		if path, err = a.command("nix", "--extra-experimental-features", "nix-command flakes", "build", "--no-link", "--print-out-paths", target); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s не е свързана с конфигурация, ползвайте link или --path", name)
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return err
	}
	if !proto.ValidStorePath(path) {
		return fmt.Errorf("%s не е цял път в Nix store", path)
	}
	r := proto.Release{Expires: time.Now().Add(valid).UTC(), Kind: kind, Path: path, Note: note}
	if kind == proto.KindNixOS {
		if _, err := os.Stat(filepath.Join(path, "bin/switch-to-configuration")); err != nil {
			return errors.New("това не е NixOS система")
		}
		host, _ := os.ReadFile(filepath.Join(path, "etc/hostname"))
		r.Hostname = strings.TrimSpace(string(host))
		v, err := a.store.View(m.ID)
		if err != nil {
			return err
		}
		if now := v.Status.Report.Hostname; now != "" && now != r.Hostname {
			if !rename {
				return fmt.Errorf("системата е за %q, а машината се казва %q, при умишлена смяна добавете --rename", r.Hostname, now)
			}
			r.Hostname = now
		}
		var src agent.Source
		if files.ReadJSON(filepath.Join(path, "etc/nixagent/source.json"), &src) == nil {
			r.Revision = src.Revision
		}
	}
	if !noPublish {
		if len(link.Publish) == 0 {
			fmt.Fprintln(os.Stderr, "Няма команда за качване, приемам, че системата вече е в кеша.")
		} else {
			fmt.Fprintln(os.Stderr, "Качвам в кеша")
			cmd := exec.CommandContext(a.ctx, link.Publish[0], append(link.Publish[1:], path)...)
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("качването не успя, нищо не е изпратено: %w", err)
			}
		}
	}
	if r.Digest, err = proto.ClosureDigest(a.ctx, path); err != nil {
		return err
	}
	if r, err = a.store.AddRelease(m.ID, r, key); err != nil {
		return err
	}
	fmt.Printf("Издание %d за %s: %s\n", r.Seq, m.Ref(), hub.Short(path))
	action := proto.ActionStage
	if apply {
		action = proto.ActionApply
	}
	return a.order(m.ID, action, r.Seq, replace, 24*time.Hour, wait)
}

// base is the system an update may replace. A system that was put in place on
// the machine itself is replaced only when the administrator says so.
func (a app) base(m hub.Machine, replace bool) (string, error) {
	v, err := a.store.View(m.ID)
	if err != nil {
		return "", err
	}
	st := v.Status
	if st.Report.System == "" {
		return "", fmt.Errorf("%s още не е съобщила коя система ползва", m.Ref())
	}
	if v.Expected != "" && v.Expected != st.Report.System && !replace {
		return "", fmt.Errorf("%s работи със система, сложена на място: %s. Проверете дали вашата конфигурация съдържа тази промяна и добавете --replace-local", m.Ref(), hub.Short(st.Report.System))
	}
	return st.Report.System, nil
}

// rollback signs a new release for an earlier path. Machines never accept an
// older number, so a captured old release cannot bring back a vulnerable system.
func (a app) rollback(name string, seq uint64, replace bool, valid, wait time.Duration) error {
	v, err := a.store.View(name)
	if err != nil {
		return err
	}
	key, err := a.key("release")
	if err != nil {
		return err
	}
	// Only systems that the machine has confirmed are worth returning to.
	m, applied := v.Machine, v.Applied
	if len(applied) == 0 {
		return errors.New("няма издание, потвърдено от машината")
	}
	current, err := a.store.SignedRelease(m.ID, applied[len(applied)-1], files.Public(key))
	if err != nil {
		return err
	}
	var r proto.Release
	for i := len(applied) - 1; i >= 0 && r.Seq == 0; i-- {
		if seq > 0 && applied[i] != seq {
			continue
		}
		// Sign again only what this administrator has already signed.
		c, err := a.store.SignedRelease(m.ID, applied[i], files.Public(key))
		if err != nil {
			return err
		}
		if c.Path != current.Path {
			r = c
		}
	}
	if r.Seq == 0 {
		return errors.New("няма по-ранно потвърдено издание")
	}
	r.Note, r.Expires = fmt.Sprintf("връщане към издание %d", r.Seq), time.Now().Add(30*24*time.Hour).UTC()
	if r, err = a.store.AddRelease(m.ID, r, key); err != nil {
		return err
	}
	fmt.Printf("Издание %d за %s: %s, %s\n", r.Seq, m.Ref(), hub.Short(r.Path), r.Note)
	return a.order(m.ID, proto.ActionApply, r.Seq, replace, valid, wait)
}

func (a app) order(name, action string, release uint64, replace bool, valid, wait time.Duration) error {
	r, err := a.send(name, action, release, replace, valid, wait)
	if err != nil || r == nil {
		return err
	}
	fmt.Println(r.Status + ": " + r.Message)
	return nil
}

// send queues an order and waits for its result. A nil result means that the
// machine has not answered yet and the order stays queued.
func (a app) send(name, action string, release uint64, replace bool, valid, wait time.Duration) (*proto.Result, error) {
	key, err := a.key("operator")
	if err != nil {
		return nil, err
	}
	m, err := a.store.Find(name)
	if err != nil {
		return nil, err
	}
	base := ""
	if action == proto.ActionApply {
		if base, err = a.base(m, replace); err != nil {
			return nil, err
		}
	}
	seq, err := a.store.AddOrder(m.ID, action, release, base, valid, key)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "Задача %d (%s) чака машината\n", seq, action)
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		r, err := a.store.Result(m.ID, seq)
		if err == nil {
			if r.Status != proto.StatusOK {
				return &r, fmt.Errorf("задача %d: %s: %s", seq, r.Status, r.Message)
			}
			return &r, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		select {
		case <-a.ctx.Done():
			fmt.Fprintln(os.Stderr, "Спирам чакането, задачата остава за машината.")
			return nil, nil
		case <-time.After(500 * time.Millisecond):
		}
	}
	fmt.Fprintln(os.Stderr, "Още няма отговор. Задачата остава за следващото обаждане, вижте nixagentctl list.")
	return nil, nil
}

func (a app) config(name string, wait time.Duration) error {
	r, err := a.send(name, proto.ActionConfig, 0, false, time.Hour, wait)
	if err != nil || r == nil {
		return err
	}
	var e agent.Export
	if err := json.Unmarshal(r.Data, &e); err != nil {
		return err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(escapeJSON(data))
	return nil
}

// escapeJSON writes the characters that a terminal could obey as \u escapes. JSON
// itself escapes only the oldest of them. The content of the files stays the same.
func escapeJSON(data []byte) string {
	var out strings.Builder
	for _, r := range string(data) {
		if r == '\n' || unicode.IsPrint(r) {
			out.WriteRune(r)
			continue
		}
		for _, half := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, "\\u%04x", half)
		}
	}
	return out.String()
}
