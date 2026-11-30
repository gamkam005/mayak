package redact

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	Add("203.0.113.7:443", "cdn-front.example.net", "")
	s := String(`сервер 203.0.113.7:443 (SNI cdn-front.example.net)`)
	if strings.Contains(s, "203.0.113.7") || strings.Contains(s, "cdn-front") {
		t.Fatalf("не замазано: %s", s)
	}
	if !strings.Contains(s, "203.*.*.*:443") || !strings.Contains(s, "c***.net") {
		t.Fatalf("неожиданная маска: %s", s)
	}
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server":"203.0.113.7:443","sni":"cdn-front.example.net"}`))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/stats", nil))
	if b := rec.Body.String(); strings.Contains(b, "203.0.113.7") || strings.Contains(b, "cdn-front") {
		t.Fatalf("ответ API не замазан: %s", b)
	}
	SetEnabled(false)
	defer SetEnabled(true)
	if s := String("203.0.113.7"); s != "203.0.113.7" {
		t.Fatalf("при -show-server замазывать не надо: %s", s)
	}
}
