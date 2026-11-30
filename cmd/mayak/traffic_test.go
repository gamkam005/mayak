package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net"

	"mayak/internal/route"
)

func TestTrafficHandlersWithoutRouterAPI(t *testing.T) {
	dir := t.TempDir()
	rt := route.New(route.Config{Mode: route.ModeAuto, Tunnel: func(c net.Conn, _ string) { _ = c.Close() }})
	hs := setupTraffic(trafficOpts{API: "off", Routes: filepath.Join(dir, "user-routes.json")}, rt, t.Logf)
	post := func(body string) map[string]any {
		w := httptest.NewRecorder()
		hs["/api/traffic/route"](w, httptest.NewRequest(http.MethodPost, "/api/traffic/route", strings.NewReader(body)))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		out["_code"] = w.Code
		return out
	}
	if o := post(`{"op":"add","value":"https://www.youtube.com/watch?v=1","note":"Pixel"}`); o["ok"] != true || o["router"] != false {
		t.Fatalf("добавление: %v", o)
	}
	if hit, _ := rt.InTunnelList("rr5---sn.youtube.com"); !hit {
		t.Fatal("МАЯК не пустил поддомен в туннель сразу после добавления")
	}
	if o := post(`{"op":"add","value":"192.168.50.1"}`); o["ok"] != false || o["_code"] != 400 {
		t.Fatalf("локальный адрес: %v", o)
	}
	w := httptest.NewRecorder()
	hs["/api/traffic"](w, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
	var snap struct {
		API    struct{ On bool }
		Routes []struct{ Kind, Value string }
	}
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if snap.API.On || len(snap.Routes) != 1 || snap.Routes[0].Value != "youtube.com" {
		t.Fatalf("лента: %s", w.Body.String())
	}
	if o := post(`{"op":"remove","kind":"domain","value":"youtube.com"}`); o["found"] != true {
		t.Fatalf("удаление: %v", o)
	}
	if hit, _ := rt.InTunnelList("youtube.com"); hit {
		t.Fatal("после удаления всё ещё в туннеле")
	}
}

func TestResolveAPIAddr(t *testing.T) {
	if a := resolveAPIAddr(trafficOpts{API: "auto", PassFile: "/nonexistent/x"}); a != "" {
		t.Fatalf("auto без файла пароля: %q", a)
	}
	if a := resolveAPIAddr(trafficOpts{API: "10.0.0.1"}); a != "10.0.0.1:8728" {
		t.Fatalf("%q", a)
	}
	if a := resolveAPIAddr(trafficOpts{API: "off"}); a != "" {
		t.Fatalf("%q", a)
	}
}

func TestEnsurePassFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "mayak-api.pass")
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	ensurePassFile(trafficOpts{API: "off", PassFile: p}, logf)
	if fileExists(p) {
		t.Fatal("off: файл создан")
	}
	ensurePassFile(trafficOpts{API: "auto", PassFile: p}, logf)
	b, err := os.ReadFile(p)
	if err != nil || len(strings.TrimSpace(string(b))) != 32 {
		t.Fatalf("пароль: %q %v", b, err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("права %v", st.Mode())
	}
	for _, l := range logged {
		if strings.Contains(l, strings.TrimSpace(string(b))) {
			t.Fatal("пароль в журнале")
		}
	}
	ensurePassFile(trafficOpts{API: "auto", PassFile: p}, logf)
	if b2, _ := os.ReadFile(p); string(b2) != string(b) {
		t.Fatal("пароль перезаписан")
	}
	ensurePassFile(trafficOpts{API: "auto", PassFile: filepath.Join(d, "nope", "x.pass")}, logf)
	if fileExists(filepath.Join(d, "nope", "x.pass")) {
		t.Fatal("создан в несуществующей папке")
	}
}
