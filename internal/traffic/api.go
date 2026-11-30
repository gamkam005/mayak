package traffic

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"mayak/internal/ros"
)

// APIConfig — доступ к RouterOS API из контейнера.
type APIConfig struct {
	Addr     string // 172.17.0.1:8728
	User     string // mayak-api
	PassFile string // /data/mayak-api.pass — пароль только из файла
	FWD      string // FWD-записи для «домена с поддоменами»: auto (по умолчанию) | off | first | IP
	Logf     func(string, ...any)
	OnUp     func() // API снова доступен после ошибки (например, пароль создали заново)
}

// Router — ленивое соединение с API роутера: подключается при первом запросе,
// переподключается после обрыва, пароль читает из файла при каждом входе.
type Router struct {
	cfg APIConfig

	mu      sync.Mutex
	c       *ros.Conn
	ident   string
	lastErr string
	errAt   time.Time
	dialAt  time.Time
	wait    time.Duration // пауза между попытками входа: 10 с, при той же ошибке — вдвое, до минуты
}

// maxSession — сессию API переоткрываем раз в 10 минут: так новый пароль из файла
// подхватывается, а удалённый на роутере пользователь перестаёт работать.
const maxSession = 10 * time.Minute

// NewRouter — nil, если API не настроен (нет адреса или файла пароля).
func NewRouter(cfg APIConfig) *Router {
	if cfg.Addr == "" || cfg.PassFile == "" {
		return nil
	}
	if cfg.User == "" {
		cfg.User = "mayak-api"
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Router{cfg: cfg}
}

func readPass(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("файл пароля пустой")
	}
	return s, nil
}

// Do выполняет f с живым соединением; при сетевой ошибке — одна попытка переподключиться.
func (r *Router) Do(f func(*ros.Conn) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.c != nil && time.Since(r.dialAt) > maxSession {
		_ = r.c.Close()
		r.c = nil
	}
	for try := 0; try < 2; try++ {
		if r.c == nil {
			if !r.errAt.IsZero() && time.Since(r.errAt) < r.wait && try == 0 {
				return errors.New(r.lastErr)
			}
			pass, err := readPass(r.cfg.PassFile)
			if err != nil {
				return r.fail("пароль API: " + err.Error())
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			c, err := ros.Dial(ctx, r.cfg.Addr, r.cfg.User, pass)
			cancel()
			if err != nil {
				return r.fail("API роутера: " + err.Error())
			}
			r.c, r.dialAt = c, time.Now()
			r.ident, _ = c.Identity()
			if r.lastErr != "" {
				r.cfg.Logf("трафик: API роутера снова на связи (%s)", r.ident)
				if r.cfg.OnUp != nil {
					go r.cfg.OnUp()
				}
			}
			r.lastErr, r.errAt, r.wait = "", time.Time{}, 0
		}
		err := f(r.c)
		if err == nil {
			return nil
		}
		var t *ros.Trap
		if errors.As(err, &t) || errors.Is(err, ros.ErrNotAllowed) {
			return err // ответ роутера — соединение живо
		}
		var ne net.Error
		_ = r.c.Close()
		r.c = nil
		if try == 1 || !(errors.As(err, &ne) || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "reset")) {
			return r.fail("API роутера: " + err.Error())
		}
	}
	return nil
}

func (r *Router) fail(msg string) error {
	if msg != r.lastErr {
		r.cfg.Logf("трафик: %s", msg)
		r.wait = 10 * time.Second
	} else if r.wait = r.wait * 2; r.wait > time.Minute || r.wait == 0 {
		r.wait = time.Minute
	}
	r.lastErr, r.errAt = msg, time.Now()
	return errors.New(msg)
}

// Status — для панели.
func (r *Router) Status() (ident, lastErr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ident, r.lastErr
}

// ---------- синхронизация «Моих добавлений» ----------

func commentFor(rt Route) string { return ros.CommentPrefix + " " + rt.Value }

// fwdServer — куда пересылать FWD-записи «домена с поддоменами» (пусто — FWD не ставим).
//
//	auto (по умолчанию): на тот же DNS, что у роутера первым (путь запросов не меняется),
//	  но только если на роутере не включён общий use-doh-server — с ним RouterOS 7.25
//	  не наполняет address-list у FWD (проверено на CHR);
//	off: без FWD; first: первый DNS роутера в любом случае; IP: этот DNS.
//
// FWD добавляет адрес в mayak-user ещё до ответа устройству — первое же соединение идёт
// через МАЯК. Без FWD (или если имя уже занято другой FWD-записью) работает WatchDNS:
// адреса из DNS-кэша попадают в список через несколько секунд.
func (r *Router) fwdServer(c *ros.Conn) string {
	switch r.cfg.FWD {
	case "off":
		return ""
	case "", "auto", "first":
		srv, doh, err := c.DNSServers()
		if err != nil || len(srv) == 0 || (doh && r.cfg.FWD != "first") {
			return ""
		}
		return srv[0]
	default:
		return r.cfg.FWD
	}
}

// SyncResult — что сделала синхронизация.
type SyncResult struct {
	Added, Removed int
	FWD            string
	Errors         []string
}

// Sync приводит mayak-user и FWD-записи на роутере к списку routes.
// Трогает только записи с комментарием «mayak-user:».
func (r *Router) Sync(routes []Route) (SyncResult, error) {
	var res SyncResult
	err := r.Do(func(c *ros.Conn) error {
		res = SyncResult{}
		have, err := c.AddressList(ros.UserList)
		if err != nil {
			return err
		}
		want := map[string]Route{}
		for _, rt := range routes {
			want[rt.Value] = rt
		}
		seen := map[string]bool{}
		domains := map[string]bool{}
		for _, rt := range routes {
			if rt.Kind == "domain" {
				domains[rt.Value] = true
			}
		}
		for _, e := range have {
			if n, ok := strings.CutPrefix(e.Comment, "created for "); ok && e.Dynamic {
				// адрес от FWD-записи «домена с поддоменами»; домен убрали — убираем и его
				var ds []string
				for d := range domains {
					ds = append(ds, d)
				}
				if matchDomain(strings.TrimSuffix(n, "."), ds) == "" {
					if err := c.RemoveUserAddress(e.ID); err == nil {
						res.Removed++
					}
				}
				continue
			}
			if !strings.HasPrefix(e.Comment, ros.CommentPrefix) {
				continue
			}
			if d, ok := strings.CutPrefix(e.Comment, ros.CommentPrefix+" dns "); ok {
				if !domains[d] { // домен убрали — его временные адреса тоже
					if err := c.RemoveUserAddress(e.ID); err == nil {
						res.Removed++
					}
				}
				continue
			}
			if e.Dynamic {
				continue
			}
			v := strings.TrimSpace(strings.TrimPrefix(e.Comment, ros.CommentPrefix))
			if _, ok := want[v]; ok && (e.Address == v || strings.TrimSuffix(e.Address, "/32") == v) && !seen[v] {
				seen[v] = true
				continue
			}
			if err := c.RemoveUserAddress(e.ID); err != nil {
				res.Errors = append(res.Errors, err.Error())
			} else {
				res.Removed++
			}
		}
		for v, rt := range want {
			if seen[v] {
				continue
			}
			if err := c.AddUserAddress(v, commentFor(rt)); err != nil {
				if !strings.Contains(err.Error(), "already have") {
					res.Errors = append(res.Errors, v+": "+err.Error())
				}
				continue
			}
			res.Added++
		}
		fwd := r.fwdServer(c)
		res.FWD = fwd
		dns, err := c.UserDNS()
		if err != nil {
			res.Errors = append(res.Errors, "DNS: "+err.Error())
			return nil
		}
		dseen := map[string]bool{}
		for _, d := range dns {
			rt, ok := want[d.Name]
			if fwd != "" && ok && rt.Kind == "domain" && d.Type == "FWD" && d.ForwardTo == fwd && !dseen[d.Name] {
				dseen[d.Name] = true
				continue
			}
			if err := c.RemoveUserFWD(d.ID); err != nil {
				res.Errors = append(res.Errors, err.Error())
			} else {
				res.Removed++
			}
		}
		if fwd == "" {
			return nil
		}
		for v, rt := range want {
			if rt.Kind != "domain" || dseen[v] {
				continue
			}
			if err := c.AddUserFWD(v, fwd, commentFor(rt)); err != nil {
				res.Errors = append(res.Errors, v+" (DNS): "+err.Error())
				continue
			}
			res.Added++
		}
		return nil
	})
	return res, err
}

// matchDomain — какому «домену с поддоменами» соответствует имя.
func matchDomain(name string, domains []string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return d
		}
	}
	return ""
}

// WatchDNS — один проход: адреса из DNS-кэша роутера для имён из «доменов с поддоменами»
// добавляются в mayak-user на сутки (кэш — то, что спрашивали устройства сети через роутер).
// missing — на роутере нет какой-то из постоянных записей (список чистили руками или откатом):
// нужна синхронизация.
func (r *Router) WatchDNS(routes []Route) (added int, missing bool, err error) {
	if len(routes) == 0 {
		return 0, false, nil
	}
	var domains []string
	for _, rt := range routes {
		if rt.Kind == "domain" {
			domains = append(domains, rt.Value)
		}
	}
	err = r.Do(func(c *ros.Conn) error {
		have, err := c.AddressList(ros.UserList)
		if err != nil {
			return err
		}
		in, own := map[string]bool{}, map[string]bool{}
		for _, e := range have {
			in[e.Address] = true
			if !e.Dynamic {
				own[e.Comment] = true
			}
		}
		for _, rt := range routes {
			if !own[commentFor(rt)] {
				missing = true
			}
		}
		if len(domains) == 0 {
			return nil
		}
		dc, err := c.DNSCache()
		if err != nil {
			return err
		}
		cname := map[string]string{} // цель → имя, которое спросили
		for _, e := range dc {
			if e.Type == "CNAME" {
				cname[strings.ToLower(e.Data)] = strings.ToLower(e.Name)
			}
		}
		for _, e := range dc {
			if e.Type != "A" && e.Type != "" {
				continue
			}
			ip := net.ParseIP(e.Data)
			if ip == nil || ip.To4() == nil || in[ip.String()] {
				continue
			}
			n := strings.ToLower(e.Name)
			d := matchDomain(n, domains)
			for i := 0; d == "" && i < 5; i++ {
				p, ok := cname[n]
				if !ok {
					break
				}
				n = p
				d = matchDomain(n, domains)
			}
			if d == "" {
				continue
			}
			if err := c.AddUserDNSAddress(ip.String(), d, "1d"); err == nil {
				added++
				in[ip.String()] = true
			}
		}
		return nil
	})
	return added, missing, err
}

// SetOnUp — вызов, когда API снова доступен после ошибки.
func (r *Router) SetOnUp(f func()) {
	r.mu.Lock()
	r.cfg.OnUp = f
	r.mu.Unlock()
}
