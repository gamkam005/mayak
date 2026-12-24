package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mayak/internal/route"
	"mayak/internal/traffic"
)

// trafficOpts — флаги вкладки «Трафик».
type trafficOpts struct {
	API      string // auto | off | host:port
	User     string
	PassFile string
	FWD      string
	Routes   string
}

// defaultGateway — шлюз по умолчанию из /proc/net/route (в контейнере RouterOS это роутер).
func defaultGateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 3 && fs[1] == "00000000" && fs[2] != "00000000" {
			b, err := hex.DecodeString(fs[2])
			if err != nil || len(b) != 4 {
				continue
			}
			v := binary.LittleEndian.Uint32(b)
			return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4().String()
		}
	}
	return ""
}

func localIPs() []string {
	var out []string
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

func localNets() []*net.IPNet {
	var out []*net.IPNet
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			out = append(out, n)
		}
	}
	return out
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// ensurePassFile — в контейнере (есть папка файла пароля, режим auto) МАЯК сам создаёт
// случайный пароль для пользователя API. Скрипт mayak-traffic-api.rsc на роутере читает
// его из файла и ставит пользователю: так пароль не попадает ни в журнал роутера
// (/file add contents=… туда пишется), ни в env, ни на экран.
func ensurePassFile(o trafficOpts, logf func(string, ...any)) {
	if strings.ToLower(strings.TrimSpace(o.API)) != "auto" || o.PassFile == "" || fileExists(o.PassFile) {
		return
	}
	if st, err := os.Stat(filepath.Dir(o.PassFile)); err != nil || !st.IsDir() {
		return
	}
	const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return
	}
	for i := range b {
		b[i] = abc[int(b[i])%len(abc)]
	}
	if err := os.WriteFile(o.PassFile, append(b, '\n'), 0o600); err != nil {
		logf("трафик: не удалось создать файл пароля API: %v", err)
		return
	}
	logf("трафик: создан пароль для пользователя API роутера (%s); чтобы включить ленту, импортируйте на роутере mayak-traffic-api.rsc", o.PassFile)
}

// resolveAPIAddr: auto — включено, если есть файл пароля; адрес — шлюз контейнера:8728.
func resolveAPIAddr(o trafficOpts) string {
	switch strings.ToLower(strings.TrimSpace(o.API)) {
	case "", "off", "no", "false":
		return ""
	case "auto":
		if !fileExists(o.PassFile) {
			return ""
		}
		gw := defaultGateway()
		if gw == "" {
			return ""
		}
		return net.JoinHostPort(gw, "8728")
	default:
		if _, _, err := net.SplitHostPort(o.API); err != nil {
			return net.JoinHostPort(o.API, "8728")
		}
		return o.API
	}
}

func defaultRoutesPath() string {
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		return "/data/user-routes.json"
	}
	return besideExe("user-routes.json")
}

// setupTraffic — вкладка «Трафик»: хранилище, синхронизация с роутером, ручки API.
func setupTraffic(o trafficOpts, rt *route.Router, logf func(string, ...any)) map[string]http.HandlerFunc {
	h, _ := setupTrafficEnv(o, rt, logf)
	return h
}

// trafficEnv — то, что вкладка «Трафик» отдаёт разделу «Маршруты через МАЯК» в настройках.
type trafficEnv struct {
	store   *traffic.Store
	rr      *traffic.Router
	loadErr bool
	dir     string
	kick    func()
}

func setupTrafficEnv(o trafficOpts, rt *route.Router, logf func(string, ...any)) (map[string]http.HandlerFunc, *trafficEnv) {
	if o.Routes == "" {
		o.Routes = defaultRoutesPath()
	}
	store, err := traffic.OpenStore(o.Routes)
	// H-09: при ошибке чтения/разбора user-routes.json не запускаем удаляющую синхронизацию
	// с MikroTik, чтобы временный сбой диска или битый JSON не стёр маршруты mayak-user.
	loadErr := err != nil
	if loadErr {
		logf("трафик: ошибка чтения %s (%v) — автосинхронизация с роутером приостановлена до исправления файла", o.Routes, err)
	}
	ensurePassFile(o, logf)
	addr := resolveAPIAddr(o)
	var rr *traffic.Router
	if addr != "" {
		rr = traffic.NewRouter(traffic.APIConfig{Addr: addr, User: o.User, PassFile: o.PassFile, FWD: o.FWD, Logf: logf})
		logf("трафик: API роутера %s, пользователь %s (пароль из %s)", addr, o.User, o.PassFile)
	} else {
		logf("трафик: API роутера не настроен — во вкладке только соединения через сам МАЯК")
	}
	feed := &traffic.Feed{R: rr, Store: store, OwnIPs: localIPs(), Gateway: defaultGateway(), OwnNets: localNets()}
	if rt != nil {
		feed.Flows = rt.Flows
	}
	kick := make(chan struct{}, 1)
	store.OnChange(func(rs []traffic.Route) {
		if rt != nil {
			rt.SetUserTunnel(traffic.TunnelHosts(rs))
		}
		select {
		case kick <- struct{}{}:
		default:
		}
	})
	if rr != nil {
		rr.SetOnUp(func() { // после отката/переустановки rsc — сразу вернуть свои записи
			select {
			case kick <- struct{}{}:
			default:
			}
		})
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			retry := time.NewTimer(time.Hour)
			retry.Stop()
			retryWait, lastMsg := 30*time.Second, ""
			for {
				select {
				case <-kick:
				case <-t.C:
				case <-retry.C:
				}
				time.Sleep(300 * time.Millisecond) // склеить пачку нажатий
				if loadErr {
					continue
				}
				res, err := rr.Sync(store.List())
				msg := ""
				switch {
				case err != nil:
					msg = "не синхронизировано: " + err.Error()
				case len(res.Errors) > 0:
					msg = fmt.Sprintf("синхронизировано с ошибками (%d): %s", len(res.Errors), res.Errors[0])
				default:
					msg = fmt.Sprintf("синхронизировано %s", time.Now().Format("15:04:05"))
					if res.Added+res.Removed > 0 {
						logf("трафик: mayak-user на роутере: +%d −%d", res.Added, res.Removed)
					}
				}
				if err != nil || len(res.Errors) > 0 {
					if !strings.HasPrefix(lastMsg, msg[:min(len(msg), 24)]) {
						logf("трафик: %s", msg)
					}
					retry.Reset(retryWait) // роутер мог быть недоступен — повторим
					retryWait = min(retryWait*2, 10*time.Minute)
				} else {
					retryWait = 30 * time.Second
				}
				lastMsg = msg
				if err == nil {
					_, _, _ = rr.WatchDNS(store.List()) // адреса поддоменов из кэша — сразу, не через 20 с
				}
				feed.SetSyncMsg(msg)
				feed.Invalidate()
			}
		}()
	}
	if rr != nil {
		go func() { // «домен с поддоменами»: адреса из DNS-кэша роутера
			for {
				time.Sleep(10 * time.Second)
				n, missing, err := rr.WatchDNS(store.List())
				if err == nil && n > 0 {
					logf("трафик: в mayak-user добавлено адресов из DNS: %d", n)
				}
				if err == nil && missing { // записи пропали с роутера — вернуть
					select {
					case kick <- struct{}{}:
					default:
					}
				}
			}
		}()
	}
	h := map[string]http.HandlerFunc{
		"/api/traffic": func(w http.ResponseWriter, r *http.Request) {
			writeJS(w, http.StatusOK, feed.Snapshot())
		},
		"/api/traffic/route": func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "POST", http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				Op    string `json:"op"`
				Kind  string `json:"kind"`
				Value string `json:"value"`
				Note  string `json:"note"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil {
				writeJS(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "неверный JSON"})
				return
			}
			if len(in.Note) > 80 {
				in.Note = in.Note[:80]
			}
			var out map[string]any
			switch in.Op {
			case "add":
				rt, err := store.Add(in.Kind, in.Value, in.Note)
				if err != nil {
					writeJS(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
					return
				}
				logf("трафик: через МАЯК добавлено %s %s", rt.Kind, rt.Value)
				out = map[string]any{"ok": true, "route": rt}
			case "remove":
				found, err := store.Remove(in.Kind, in.Value)
				if err != nil {
					writeJS(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
					return
				}
				if found {
					logf("трафик: убрано из «Моих добавлений» %s", in.Value)
				}
				out = map[string]any{"ok": true, "found": found}
			default:
				writeJS(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "op: add или remove"})
				return
			}
			out["routes"] = store.List()
			out["router"] = rr != nil
			writeJS(w, http.StatusOK, out)
		},
	}
	env := &trafficEnv{store: store, rr: rr, loadErr: loadErr, dir: filepath.Dir(o.Routes)}
	env.kick = func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	return h, env
}
