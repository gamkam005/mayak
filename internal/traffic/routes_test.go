package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/ros/rosfake"
)

func merlinFixture(t *testing.T) (*Merlin, string) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "sites.txt"), []byte("youtube.com\nx.com\ndiscord.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "user-sites.txt"), []byte("# свои сайты и IP через МАЯК\n# Grok Bot / Cursor\ncursor.com\ngrok.com\nx.ai\n# Telegram\nt.me\n91.108.4.0/22\n"), 0o666)
	_ = os.WriteFile(filepath.Join(dir, "user-routes.json"), []byte(`{"routes":[{"kind":"domain","value":"grok.com","added":2,"note":"вручную"},{"kind":"domain","value":"cloudflareinsights.com","added":1,"note":"вручную"}]}`), 0o644)
	st, err := OpenStore(filepath.Join(dir, "user-routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	applies := 0
	m := &Merlin{Dir: dir, Store: st, Apply: func() (string, error) { applies++; return "применено", nil }}
	_ = applies
	return m, dir
}

func findE(res ListResult, v string) *ListEntry {
	for i := range res.Entries {
		if res.Entries[i].Value == v {
			return &res.Entries[i]
		}
	}
	return nil
}

func read(t *testing.T, p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestMerlinListAll(t *testing.T) {
	m, dir := merlinFixture(t)
	res, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if res.Platform != "merlin" || !res.CanReset {
		t.Fatalf("%+v", res)
	}
	// cloudflareinsights.com было только в user-routes.json — зеркало перенесло его в user-sites.txt
	if !strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "cloudflareinsights.com") {
		t.Fatal("зеркало «Моих добавлений» не попало в user-sites.txt")
	}
	for _, v := range []string{"youtube.com", "grok.com", "x.ai", "91.108.4.0/22", "cloudflareinsights.com"} {
		if findE(res, v) == nil {
			t.Fatalf("нет %s в %+v", v, res.Entries)
		}
	}
	if e := findE(res, "youtube.com"); e.Source != "base" || e.Kind != "domain" {
		t.Fatalf("youtube: %+v", e)
	}
	if e := findE(res, "grok.com"); e.Source != "user" || len(e.Origins) != 2 || e.Note != "вручную" {
		t.Fatalf("grok: %+v", e)
	}
	if e := findE(res, "x.ai"); e.Note != "Grok Bot / Cursor" {
		t.Fatalf("комментарий группы: %+v", e)
	}
	if e := findE(res, "91.108.4.0/22"); e.Kind != "ip" || e.Note != "Telegram" {
		t.Fatalf("ip: %+v", e)
	}
	if res.Counts["all"] != 9 || res.Counts["base"] != 3 || res.Counts["ips"] != 1 {
		t.Fatalf("counts: %v %d", res.Counts, len(res.Entries))
	}
	if strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "\ngrok.com\n") == false {
		t.Fatal("grok пропал")
	}
}

func TestMerlinCRUD(t *testing.T) {
	m, dir := merlinFixture(t)
	if _, _, err := m.Add("", "https://www.Mayak-Selftest.invalid/x", "тест"); err != nil {
		t.Fatal(err)
	}
	us := read(t, filepath.Join(dir, "user-sites.txt"))
	if !strings.Contains(us, "mayak-selftest.invalid # тест") {
		t.Fatalf("user-sites: %s", us)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "user-routes.json")), "mayak-selftest.invalid") {
		t.Fatal("нет в user-routes.json")
	}
	if _, _, err := m.Add("", "grok.com", ""); err != ErrDuplicate && (err == nil || !strings.Contains(err.Error(), "уже есть")) {
		t.Fatalf("дубликат: %v", err)
	}
	if _, _, err := m.Add("", "не домен", ""); err == nil {
		t.Fatal("валидация")
	}
	if _, _, err := m.Add("", "192.168.1.1", ""); err == nil {
		t.Fatal("локальный IP")
	}
	// редактирование своей записи
	if _, _, err := m.Edit("domain", "mayak-selftest.invalid", "mayak-selftest2.invalid", "тест2"); err != nil {
		t.Fatal(err)
	}
	us = read(t, filepath.Join(dir, "user-sites.txt"))
	ur := read(t, filepath.Join(dir, "user-routes.json"))
	if strings.Contains(us, "mayak-selftest.invalid") || !strings.Contains(us, "mayak-selftest2.invalid # тест2") ||
		strings.Contains(ur, "mayak-selftest.invalid") || !strings.Contains(ur, "mayak-selftest2.invalid") {
		t.Fatalf("после edit:\n%s\n%s", us, ur)
	}
	if _, _, err := m.Edit("domain", "mayak-selftest2.invalid", "x.ai", ""); err == nil {
		t.Fatal("edit в дубликат")
	}
	if _, err := m.Delete("domain", "mayak-selftest2.invalid"); err != nil {
		t.Fatal(err)
	}
	us = read(t, filepath.Join(dir, "user-sites.txt"))
	ur = read(t, filepath.Join(dir, "user-routes.json"))
	if strings.Contains(us, "selftest") || strings.Contains(ur, "selftest") {
		t.Fatalf("после delete:\n%s\n%s", us, ur)
	}
	if _, err := m.Delete("domain", "mayak-selftest2.invalid"); err == nil {
		t.Fatal("повторное удаление")
	}
	// grok.com в двух местах — удаляется из обоих
	if _, err := m.Delete("domain", "grok.com"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "grok.com") || strings.Contains(read(t, filepath.Join(dir, "user-routes.json")), "grok.com") {
		t.Fatal("grok.com остался")
	}
	// удаление во вкладке «Трафик» убирает и из user-sites.txt
	_, _ = m.Store.Remove("domain", "x.ai")
}

func TestMerlinBaseEditDeleteReset(t *testing.T) {
	m, dir := merlinFixture(t)
	if _, _, err := m.Edit("domain", "x.com", "x2.com", "новый"); err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(dir, "sites.default.txt")) {
		t.Fatal("нет эталона")
	}
	s := read(t, filepath.Join(dir, "sites.txt"))
	if strings.Contains(s, "\nx.com\n") || !strings.Contains(s, "x2.com # новый") {
		t.Fatalf("sites: %s", s)
	}
	res, _ := m.List()
	if e := findE(res, "x2.com"); e == nil || e.Source != "base" {
		t.Fatalf("x2: %+v", e)
	}
	if _, err := m.Delete("domain", "discord.com"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(dir, "sites.txt")), "discord.com") {
		t.Fatal("discord остался")
	}
	if _, err := m.ResetBase(); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(dir, "sites.txt")) != "youtube.com\nx.com\ndiscord.com\n" {
		t.Fatalf("сброс: %q", read(t, filepath.Join(dir, "sites.txt")))
	}
	// свои не тронуты
	if !strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "grok.com") {
		t.Fatal("сброс задел свои")
	}
}

func TestMerlinTrafficTabMirror(t *testing.T) {
	m, dir := merlinFixture(t)
	m.List()
	_, _ = m.Store.Add("domain", "example.org", "из трафика")
	m.SyncMirror()
	if !strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "example.org") {
		t.Fatal("добавление из «Трафика» не попало в user-sites.txt")
	}
	_, _ = m.Store.Remove("domain", "example.org")
	m.SyncMirror()
	if strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "example.org") {
		t.Fatal("удаление из «Трафика» не убрало из user-sites.txt")
	}
	// записи, которых никогда не было в user-routes, зеркало не трогает
	if !strings.Contains(read(t, filepath.Join(dir, "user-sites.txt")), "x.ai") {
		t.Fatal("x.ai пропал")
	}
}

func mikrotikFixture(t *testing.T) (*rosfake.Server, *Mikrotik, string) {
	srv, r := fakeRouter(t)
	al := "/ip/firewall/address-list"
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "34.0.0.0/15", "comment": "mayak: Google/YouTube"})
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "cursor.com", "comment": "mayak: fqdn ai"})
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "1.2.3.4", "dynamic": "true", "comment": "created for cursor.com"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "grok.com", "comment": "mayak-user: grok.com"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "8.8.8.8", "comment": "руками в Winbox"})
	srv.Put("/ip/dns/static", map[string]string{"name": "youtube.com", "type": "FWD", "forward-to": "mayak-doh", "address-list": "via-mayak", "comment": "mayak", "match-subdomain": "true"})
	srv.Put("/ip/dns/static", map[string]string{"name": "grok.com", "type": "FWD", "forward-to": "8.8.4.4", "address-list": "mayak-user", "comment": "mayak-user: grok.com"})
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "user-routes.json"), []byte(`{"routes":[{"kind":"domain","value":"grok.com","added":2,"note":"вручную"}]}`), 0o644)
	st, err := OpenStore(filepath.Join(dir, "user-routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	return srv, &Mikrotik{R: r, Store: st, Dir: dir}, dir
}

func rowsWith(srv *rosfake.Server, table, key, val string) int {
	n := 0
	for _, r := range srv.Rows(table) {
		if r[key] == val {
			n++
		}
	}
	return n
}

func TestMikrotikListAndCRUD(t *testing.T) {
	srv, m, dir := mikrotikFixture(t)
	res, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if res.Platform != "mikrotik" {
		t.Fatalf("%+v", res)
	}
	for _, v := range []string{"34.0.0.0/15", "cursor.com", "youtube.com", "grok.com", "8.8.8.8"} {
		if findE(res, v) == nil {
			t.Fatalf("нет %s: %+v", v, res.Entries)
		}
	}
	if findE(res, "1.2.3.4") != nil {
		t.Fatal("динамический адрес показан как запись")
	}
	if e := findE(res, "youtube.com"); e.Source != "base" || e.Origin != "dns" {
		t.Fatalf("youtube: %+v", e)
	}
	if e := findE(res, "8.8.8.8"); e.Source != "user" || e.Note != "руками в Winbox" {
		t.Fatalf("ручная: %+v", e)
	}
	// добавление своей
	if _, _, err := m.Add("", "mayak-selftest.invalid", "тест"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Add("", "cursor.com", ""); err == nil {
		t.Fatal("дубликат с базовой")
	}
	if _, _, err := m.Edit("domain", "mayak-selftest.invalid", "mayak-selftest2.invalid", "т2"); err != nil {
		t.Fatal(err)
	}
	ur := read(t, filepath.Join(dir, "user-routes.json"))
	if strings.Contains(ur, "mayak-selftest.invalid") || !strings.Contains(ur, "mayak-selftest2.invalid") {
		t.Fatalf("edit: %s", ur)
	}
	if _, err := m.Delete("domain", "mayak-selftest2.invalid"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(dir, "user-routes.json")), "selftest") {
		t.Fatal("не удалено")
	}
	// удаление ручной записи mayak-user
	if _, err := m.Delete("ip", "8.8.8.8"); err != nil {
		t.Fatal(err)
	}
	if rowsWith(srv, "/ip/firewall/address-list", "address", "8.8.8.8") != 0 {
		t.Fatal("ручная запись mayak-user осталась")
	}
}

func TestMikrotikBaseEditDeleteReset(t *testing.T) {
	srv, m, dir := mikrotikFixture(t)
	al := "/ip/firewall/address-list"
	if _, _, err := m.Edit("domain", "cursor.com", "cursor2.com", ""); err != nil {
		t.Fatal(err)
	}
	if rowsWith(srv, al, "address", "cursor.com") != 0 || rowsWith(srv, al, "address", "cursor2.com") != 1 {
		t.Fatalf("edit base: %v", srv.Rows(al))
	}
	if rowsWith(srv, al, "address", "1.2.3.4") != 0 {
		t.Fatal("динамический адрес старого домена остался")
	}
	if !fileExists(filepath.Join(dir, "mayak-dst.default.json")) {
		t.Fatal("нет снимка")
	}
	// базовая DNS FWD
	if _, err := m.Delete("domain", "youtube.com"); err != nil {
		t.Fatal(err)
	}
	if rowsWith(srv, "/ip/dns/static", "name", "youtube.com") != 0 {
		t.Fatal("FWD youtube осталась")
	}
	if rowsWith(srv, "/ip/dns/static", "name", "grok.com") != 1 {
		t.Fatal("пользовательская FWD тронута")
	}
	if _, err := m.ResetBase(); err != nil {
		t.Fatal(err)
	}
	if rowsWith(srv, al, "address", "cursor.com") != 1 || rowsWith(srv, al, "address", "cursor2.com") != 0 ||
		rowsWith(srv, "/ip/dns/static", "name", "youtube.com") != 1 || rowsWith(srv, al, "address", "34.0.0.0/15") != 1 {
		t.Fatalf("сброс: %v %v", srv.Rows(al), srv.Rows("/ip/dns/static"))
	}
	if rowsWith(srv, al, "address", "grok.com") != 1 {
		t.Fatal("сброс задел mayak-user")
	}
}
