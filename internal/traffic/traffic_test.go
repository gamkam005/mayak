package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/ros/rosfake"
	"mayak/internal/route"
)

func TestNormalize(t *testing.T) {
	cases := []struct{ kind, in, wantK, wantV string }{
		{"", "https://www.Example.com/path?q=1", "domain", "example.com"},
		{"", "*.googlevideo.com", "domain", "googlevideo.com"},
		{"", "rutracker.org:443", "domain", "rutracker.org"},
		{"", "149.154.167.50", "ip", "149.154.167.50"},
		{"", "149.154.160.1/20", "ip", "149.154.160.0/20"},
		{"ip", "1.2.3.4:443", "ip", "1.2.3.4"},
	}
	for _, c := range cases {
		k, v, err := Normalize(c.kind, c.in)
		if err != nil || k != c.wantK || v != c.wantV {
			t.Errorf("%q → %s %s %v; ждали %s %s", c.in, k, v, err, c.wantK, c.wantV)
		}
	}
	for _, bad := range []string{"192.168.50.10", "10.0.0.0/8", "localhost", "a b.com", "x.com;reboot", ""} {
		if _, _, err := Normalize("", bad); err == nil {
			t.Errorf("%q принят", bad)
		}
	}
}

func TestStorePersistsAndNotifies(t *testing.T) {
	p := filepath.Join(t.TempDir(), "user-routes.json")
	s, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	s.OnChange(func(rs []Route) { got = TunnelHosts(rs) })
	if _, err := s.Add("", "youtube.com", "телефон"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("", "youtube.com", ""); err != nil { // повтор
		t.Fatal(err)
	}
	if _, err := s.Add("ip", "149.154.167.50", ""); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("список туннеля %v", got)
	}
	s2, _ := OpenStore(p)
	if len(s2.List()) != 2 {
		t.Fatalf("после перечтения %v", s2.List())
	}
	if ok, _ := s.Remove("domain", "youtube.com"); !ok || len(got) != 1 {
		t.Fatalf("удаление: %v %v", ok, got)
	}
}

func fakeRouter(t *testing.T) (*rosfake.Server, *Router) {
	t.Helper()
	srv, err := rosfake.Start("mayak-api", "p@ss")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	pf := filepath.Join(t.TempDir(), "mayak-api.pass")
	if err := os.WriteFile(pf, []byte("p@ss\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Put("/ip/dns", map[string]string{"servers": "10.0.0.53,8.8.4.4", "dynamic-servers": "10.0.0.54"})
	srv.Put("/system/identity", map[string]string{"name": "RB-test"})
	return srv, NewRouter(APIConfig{Addr: srv.Addr(), PassFile: pf})
}

func TestSyncTouchesOnlyOwnEntries(t *testing.T) {
	srv, r := fakeRouter(t)
	al := "/ip/firewall/address-list"
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "cursor.com", "comment": "mayak: fqdn ai"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "5.5.5.5", "comment": "руками в Winbox"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "old.example", "comment": "mayak-user: old.example"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "142.250.1.1", "dynamic": "true", "comment": ""})
	srv.Put("/ip/dns/static", map[string]string{"name": "old.example", "type": "FWD", "forward-to": "8.8.4.4", "comment": "mayak-user: old.example"})
	srv.Put("/ip/dns/static", map[string]string{"name": "nas.lan", "type": "A", "address": "192.168.50.5"})
	routes := []Route{{Kind: "domain", Value: "youtube.com"}, {Kind: "ip", Value: "149.154.160.0/20"}}
	r.cfg.FWD = "first"
	res, err := r.Sync(routes)
	if err != nil {
		t.Fatal(err)
	}
	if res.FWD != "10.0.0.53" {
		t.Fatalf("FWD %q, ждали первый DNS роутера", res.FWD)
	}
	var user []string
	for _, e := range srv.Rows(al) {
		if e["list"] == "mayak-user" {
			user = append(user, e["address"]+"|"+e["comment"])
		}
	}
	j := strings.Join(user, ",")
	for _, want := range []string{"5.5.5.5|руками в Winbox", "142.250.1.1|", "youtube.com|mayak-user: youtube.com", "149.154.160.0/20|mayak-user: 149.154.160.0/20"} {
		if !strings.Contains(j, want) {
			t.Fatalf("нет %q в %s", want, j)
		}
	}
	if strings.Contains(j, "old.example") {
		t.Fatalf("устаревшая запись осталась: %s", j)
	}
	dns := srv.Rows("/ip/dns/static")
	if len(dns) != 2 || dns[0]["name"] != "nas.lan" || dns[1]["name"] != "youtube.com" || dns[1]["forward-to"] != "10.0.0.53" {
		t.Fatalf("DNS: %v", dns)
	}
	if len(srv.Rows(al)) != 5 {
		t.Fatalf("mayak-dst тронут? %v", srv.Rows(al))
	}
	// повтор — ничего не меняет
	res, _ = r.Sync(routes)
	if res.Added+res.Removed != 0 || len(res.Errors) > 0 {
		t.Fatalf("повторная синхронизация: %+v", res)
	}
}

func TestFeedClassifies(t *testing.T) {
	srv, r := fakeRouter(t)
	ct := "/ip/firewall/connection"
	// через МАЯК (dst-nat в контейнер)
	srv.Put(ct, map[string]string{"protocol": "tcp", "src-address": "192.168.50.10:5000", "dst-address": "104.18.18.125:443", "reply-src-address": "172.17.0.2:8443", "tcp-state": "established", "orig-bytes": "5000", "repl-bytes": "90000", "repl-packets": "70", "orig-packets": "40", "dstnat": "true"})
	// мимо, оборвалось после приветствия
	srv.Put(ct, map[string]string{"protocol": "tcp", "src-address": "192.168.50.20:5001", "dst-address": "172.66.0.1:443", "reply-src-address": "172.66.0.1:443", "tcp-state": "close", "orig-bytes": "1800", "repl-bytes": "1200", "repl-packets": "3", "orig-packets": "5"})
	// мимо, нормальное
	srv.Put(ct, map[string]string{"protocol": "tcp", "src-address": "192.168.50.20:5002", "dst-address": "87.250.250.242:443", "reply-src-address": "87.250.250.242:443", "tcp-state": "established", "orig-bytes": "9000", "repl-bytes": "800000", "repl-packets": "600", "orig-packets": "300"})
	// QUIC без ответа
	srv.Put(ct, map[string]string{"protocol": "udp", "src-address": "192.168.50.20:5003", "dst-address": "142.250.74.14:443", "reply-src-address": "142.250.74.14:443", "orig-bytes": "3600", "repl-bytes": "0", "repl-packets": "0", "orig-packets": "3"})
	// собственные соединения МАЯКа и DNS — не показываем
	srv.Put(ct, map[string]string{"protocol": "tcp", "src-address": "172.17.0.2:40000", "dst-address": "1.1.1.1:443", "reply-src-address": "1.1.1.1:443"})
	srv.Put(ct, map[string]string{"protocol": "udp", "src-address": "192.168.50.20:5353", "dst-address": "8.8.8.8:53", "reply-src-address": "8.8.8.8:53"})
	srv.Put("/ip/dns/cache", map[string]string{"name": "cursor.com", "type": "A", "data": "104.18.18.125"})
	srv.Put("/ip/dns/cache", map[string]string{"name": "www.blocked.example", "type": "CNAME", "data": "edge.cdn.example"})
	srv.Put("/ip/dns/cache", map[string]string{"name": "edge.cdn.example", "type": "A", "data": "172.66.0.1"})
	srv.Put("/ip/dhcp-server/lease", map[string]string{"address": "192.168.50.20", "host-name": "Pixel-7", "mac-address": "AA:BB"})
	srv.Put("/ip/firewall/address-list", map[string]string{"list": "mayak-dst", "address": "104.18.0.0/16"})
	flows := func() []route.Flow {
		return []route.Flow{{Client: "192.168.50.10", Host: "cursor.com", Port: "443", Path: "tunnel", Why: "список туннеля", Open: true, T: time.Now().Unix()}}
	}
	st, _ := OpenStore("")
	f := &Feed{R: r, Flows: flows, Store: st, OwnIPs: []string{"172.17.0.2"}, Gateway: "172.17.0.1"}
	s := f.Snapshot()
	if !s.API.OK || s.API.Identity != "RB-test" {
		t.Fatalf("API: %+v", s.API)
	}
	if len(s.Rows) != 4 {
		t.Fatalf("строк %d: %+v", len(s.Rows), s.Rows)
	}
	by := map[string]Row{}
	for _, r := range s.Rows {
		by[r.IP] = r
	}
	if r := by["104.18.18.125"]; r.Path != PathTunnel || r.Host != "cursor.com" || r.Listed != "mayak-dst" {
		t.Fatalf("через МАЯК: %+v", r)
	}
	if r := by["172.66.0.1"]; r.Path != PathMiss || r.Suspect == "" || r.Host != "www.blocked.example" || r.ClientName != "Pixel-7" {
		t.Fatalf("мимо с блокировкой: %+v", r)
	}
	if r := by["142.250.74.14"]; r.Suspect != "QUIC без ответа" {
		t.Fatalf("QUIC: %+v", r)
	}
	if r := by["87.250.250.242"]; r.Suspect != "" || r.Path != PathMiss {
		t.Fatalf("нормальное мимо: %+v", r)
	}
	if s.Rows[0].Suspect == "" {
		t.Fatalf("подозрительные должны быть сверху: %+v", s.Rows[0])
	}
}

func TestFeedWithoutAPIShowsOnlyMayakFlows(t *testing.T) {
	flows := func() []route.Flow {
		return []route.Flow{
			{Client: "192.168.50.10", Host: "chatgpt.com", Port: "443", Path: "bypass", Strat: "tlsrec+split", Open: true, T: time.Now().Unix()},
			{Client: "192.168.50.10", Host: "chatgpt.com", Port: "443", Path: "bypass", Open: false, T: time.Now().Unix()},
			{Client: "192.168.50.11", Host: "old.example", Port: "443", Path: "tunnel", Open: false, T: time.Now().Add(-time.Hour).Unix()},
		}
	}
	f := &Feed{Flows: flows}
	s := f.Snapshot()
	if s.API.On || len(s.Rows) != 1 || s.Rows[0].N != 2 || s.Rows[0].Path != PathBypass {
		t.Fatalf("%+v", s)
	}
}

func TestWatchDNSAddsSubdomainIPs(t *testing.T) {
	srv, r := fakeRouter(t)
	dc := "/ip/dns/cache"
	srv.Put(dc, map[string]string{"name": "www.youtube.com", "type": "A", "data": "142.250.1.5"})
	srv.Put(dc, map[string]string{"name": "m.youtube.com", "type": "CNAME", "data": "youtube-ui.l.google.com"})
	srv.Put(dc, map[string]string{"name": "youtube-ui.l.google.com", "type": "A", "data": "142.250.1.6"})
	srv.Put(dc, map[string]string{"name": "notyoutube.com", "type": "A", "data": "1.2.3.4"})
	srv.Put(dc, map[string]string{"name": "ya.ru", "type": "A", "data": "5.255.255.242"})
	routes := []Route{{Kind: "domain", Value: "youtube.com"}}
	// auto + общий DoH на роутере → FWD не ставим (RouterOS тогда не наполняет address-list)
	srv.Put("/ip/dns", map[string]string{"servers": "10.0.0.53", "use-doh-server": "https://1.1.1.1/dns-query"})
	srv.Delete("/ip/dns", srv.Rows("/ip/dns")[0][".id"])
	if res, err := r.Sync(routes); err != nil || res.FWD != "" {
		t.Fatalf("FWD при DoH: %+v %v", res, err)
	}
	if len(srv.Rows("/ip/dns/static")) != 0 {
		t.Fatalf("FWD при DoH не нужен: %v", srv.Rows("/ip/dns/static"))
	}
	n, missing, err := r.WatchDNS(routes)
	if err != nil || n != 2 || missing {
		t.Fatalf("добавлено %d %v", n, err)
	}
	al := "/ip/firewall/address-list"
	var got []string
	for _, e := range srv.Rows(al) {
		got = append(got, e["address"]+"|"+e["timeout"]+"|"+e["comment"])
	}
	j := strings.Join(got, ",")
	for _, want := range []string{"142.250.1.5|1d|mayak-user: dns youtube.com", "142.250.1.6|1d|mayak-user: dns youtube.com"} {
		if !strings.Contains(j, want) {
			t.Fatalf("нет %q в %s", want, j)
		}
	}
	if strings.Contains(j, "1.2.3.4") || strings.Contains(j, "5.255") {
		t.Fatalf("лишнее: %s", j)
	}
	if n, _, _ := r.WatchDNS(routes); n != 0 {
		t.Fatalf("повтор добавил %d", n)
	}
	// постоянную запись удалили руками — WatchDNS это замечает
	for _, e := range srv.Rows(al) {
		if e["comment"] == "mayak-user: youtube.com" {
			srv.Delete(al, e[".id"])
		}
	}
	if _, missing, _ := r.WatchDNS(routes); !missing {
		t.Fatal("пропажа записи не замечена")
	}
	if _, err := r.Sync(routes); err != nil {
		t.Fatal(err)
	}
	if _, missing, _ := r.WatchDNS(routes); missing {
		t.Fatal("после синхронизации всё ещё нет записи")
	}
	// домен убрали — временные адреса тоже уходят
	if _, err := r.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if rows := srv.Rows(al); len(rows) != 0 {
		t.Fatalf("остались %v", rows)
	}
}
