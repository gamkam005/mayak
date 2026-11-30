// Package redact прячет адрес и SNI своего сервера в журнале и ответах панели
// (политика скрытности: панель и журнал RouterOS видят все, у кого есть доступ к роутеру).
// Показ можно вернуть флагом -show-server (MAYAK_SHOW_SERVER=true).
package redact

import (
	"bytes"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	mu      sync.RWMutex
	secrets []string
	off     atomic.Bool
)

// SetEnabled — включить/выключить замазывание (по умолчанию включено).
func SetEnabled(on bool) { off.Store(!on) }

// Enabled — замазывание включено.
func Enabled() bool { return !off.Load() }

// Add запоминает значения (адрес, «host:port», имя), которые нельзя показывать.
func Add(vals ...string) {
	mu.Lock()
	defer mu.Unlock()
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if h, _, err := net.SplitHostPort(v); err == nil {
			v = h
		}
		v = strings.Trim(v, "[]")
		if len(v) < 4 || v == "localhost" || strings.HasPrefix(v, "127.") || v == "0.0.0.0" || v == "::" {
			continue
		}
		dup := false
		for _, s := range secrets {
			if s == v {
				dup = true
				break
			}
		}
		if !dup {
			secrets = append(secrets, v)
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
}

// Mask — как показывать значение: IPv4 «203.*.*.*», имя «c***.example», IPv6 «2a01:***».
func Mask(v string) string {
	if ip := net.ParseIP(v); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return strconv.Itoa(int(ip4[0])) + ".*.*.*"
		}
		if i := strings.Index(v, ":"); i > 0 {
			return v[:i] + ":***"
		}
		return "***"
	}
	tld := ""
	if i := strings.LastIndex(v, "."); i > 0 {
		tld = v[i:]
	}
	return v[:1] + "***" + tld
}

// String заменяет в s все запомненные значения.
func String(s string) string {
	if off.Load() {
		return s
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, v := range secrets {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, Mask(v))
		}
	}
	return s
}

// Bytes — то же для []byte.
func Bytes(b []byte) []byte {
	if off.Load() {
		return b
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, v := range secrets {
		if bytes.Contains(b, []byte(v)) {
			b = bytes.ReplaceAll(b, []byte(v), []byte(Mask(v)))
		}
	}
	return b
}

type bufWriter struct {
	http.ResponseWriter
	buf  bytes.Buffer
	code int
}

func (w *bufWriter) WriteHeader(c int)           { w.code = c }
func (w *bufWriter) Write(b []byte) (int, error) { return w.buf.Write(b) }

// Middleware замазывает ответы /api/* (JSON для панели).
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if off.Load() || !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		bw := &bufWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(bw, r)
		out := Bytes(bw.buf.Bytes())
		w.Header().Del("Content-Length")
		w.WriteHeader(bw.code)
		_, _ = w.Write(out)
	})
}
