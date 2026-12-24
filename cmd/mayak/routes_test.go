package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/ros/rosfake"
	"mayak/internal/traffic"
)

type routesResp struct {
	OK   bool               `json:"ok"`
	Err  string             `json:"err"`
	Msg  string             `json:"msg"`
	List traffic.ListResult `json:"list"`
}

func callRoutes(t *testing.T, hs map[string]http.HandlerFunc, method, path, body string) (int, routesResp) {
	t.Helper()
	w := httptest.NewRecorder()
	hs[path](w, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out routesResp
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func hasEntry(l traffic.ListResult, v string) *traffic.ListEntry {
	for i := range l.Entries {
		if l.Entries[i].Value == v {
			return &l.Entries[i]
		}
	}
	return nil
}

func TestRoutesAPIMerlin(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "sites.txt"), []byte("youtube.com\nx.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "user-sites.txt"), []byte("# свои сайты\ngrok.com\nx.ai\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "user-routes.json"), []byte(`{"routes":[{"kind":"domain","value":"grok.com","added":1}]}`), 0o644)
	_, env := setupTrafficEnv(trafficOpts{API: "off", Routes: filepath.Join(dir, "user-routes.json")}, nil, t.Logf)
	hs := setupRoutes(env, t.Logf)
	code, r := callRoutes(t, hs, "GET", "/api/routes/list", "")
	if code != 200 || r.List.Platform != "merlin" || hasEntry(r.List, "youtube.com") == nil || hasEntry(r.List, "grok.com") == nil || hasEntry(r.List, "x.ai") == nil {
		t.Fatalf("list: %d %+v", code, r)
	}
	if hasEntry(r.List, "youtube.com").Source != "base" || hasEntry(r.List, "x.ai").Source != "user" {
		t.Fatalf("источники: %+v", r.List.Entries)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/add", `{"value":"mayak-selftest.invalid","note":"t"}`); code != 200 || !r.OK {
		t.Fatalf("add: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/add", `{"value":"grok.com"}`); code != 409 {
		t.Fatalf("дубликат: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/add", `{"value":"плохой ввод"}`); code != 400 {
		t.Fatalf("валидация: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/edit", `{"kind":"domain","value":"mayak-selftest.invalid","new_value":"mayak-selftest2.invalid","note":"t2"}`); code != 200 {
		t.Fatalf("edit: %d %+v", code, r)
	}
	if hasEntry(r.List, "mayak-selftest.invalid") != nil || hasEntry(r.List, "mayak-selftest2.invalid") == nil {
		t.Fatalf("edit list: %+v", r.List.Entries)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/delete", `{"kind":"domain","value":"mayak-selftest2.invalid"}`); code != 200 {
		t.Fatalf("delete: %d %+v", code, r)
	}
	if hasEntry(r.List, "mayak-selftest2.invalid") != nil {
		t.Fatal("остался после удаления")
	}
	if code, _ = callRoutes(t, hs, "POST", "/api/routes/delete", `{"kind":"domain","value":"mayak-selftest2.invalid"}`); code != 404 {
		t.Fatalf("повторное удаление: %d", code)
	}
	// базовый список: удалить и сбросить
	if code, r = callRoutes(t, hs, "POST", "/api/routes/delete", `{"kind":"domain","value":"x.com"}`); code != 200 || hasEntry(r.List, "x.com") != nil {
		t.Fatalf("delete base: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/reset_base", `{}`); code != 200 || hasEntry(r.List, "x.com") == nil {
		t.Fatalf("reset: %d %+v", code, r)
	}
	if code, _ = callRoutes(t, hs, "GET", "/api/routes/add", ""); code != 405 {
		t.Fatalf("GET add: %d", code)
	}
}

func TestRoutesAPIMikrotik(t *testing.T) {
	srv, err := rosfake.Start("mayak-api", "p@ss")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dir := t.TempDir()
	pf := filepath.Join(dir, "mayak-api.pass")
	_ = os.WriteFile(pf, []byte("p@ss\n"), 0o600)
	srv.Put("/system/identity", map[string]string{"name": "RB-test"})
	srv.Put("/ip/dns", map[string]string{"servers": "8.8.4.4"})
	al := "/ip/firewall/address-list"
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "34.0.0.0/15", "comment": "mayak: Google"})
	srv.Put(al, map[string]string{"list": "mayak-dst", "address": "cursor.com", "comment": "mayak: fqdn"})
	srv.Put(al, map[string]string{"list": "mayak-user", "address": "grok.com", "comment": "mayak-user: grok.com"})
	_ = os.WriteFile(filepath.Join(dir, "user-routes.json"), []byte(`{"routes":[{"kind":"domain","value":"grok.com","added":1,"note":"вручную"}]}`), 0o644)
	_, env := setupTrafficEnv(trafficOpts{API: srv.Addr(), PassFile: pf, Routes: filepath.Join(dir, "user-routes.json")}, nil, t.Logf)
	hs := setupRoutes(env, t.Logf)
	code, r := callRoutes(t, hs, "GET", "/api/routes/list", "")
	if code != 200 || r.List.Platform != "mikrotik" || hasEntry(r.List, "34.0.0.0/15") == nil || hasEntry(r.List, "cursor.com") == nil || hasEntry(r.List, "grok.com") == nil {
		t.Fatalf("list: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/add", `{"value":"mayak-selftest.invalid"}`); code != 200 {
		t.Fatalf("add: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/edit", `{"kind":"domain","value":"mayak-selftest.invalid","new_value":"mayak-selftest2.invalid"}`); code != 200 || hasEntry(r.List, "mayak-selftest2.invalid") == nil {
		t.Fatalf("edit: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/delete", `{"kind":"domain","value":"mayak-selftest2.invalid"}`); code != 200 || hasEntry(r.List, "mayak-selftest2.invalid") != nil {
		t.Fatalf("delete: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/edit", `{"kind":"domain","value":"cursor.com","new_value":"cursor2.com"}`); code != 200 || hasEntry(r.List, "cursor2.com") == nil {
		t.Fatalf("edit base: %d %+v", code, r)
	}
	if code, r = callRoutes(t, hs, "POST", "/api/routes/reset_base", `{}`); code != 200 || hasEntry(r.List, "cursor.com") == nil || hasEntry(r.List, "cursor2.com") != nil {
		t.Fatalf("reset: %d %+v", code, r)
	}
}
