package route

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Flow — одно соединение, прошедшее через МАЯК (для вкладки «Трафик»).
type Flow struct {
	ID     uint64 `json:"id"`
	T      int64  `json:"t"`      // начало, unix
	Client string `json:"client"` // IP устройства (или роутера при socksify)
	Host   string `json:"host"`   // имя из SNI/Host или адрес
	Port   string `json:"port"`
	Path   string `json:"path"` // tunnel | bypass (напрямую с обходом) | direct | fail | ?
	Why    string `json:"why,omitempty"`
	Strat  string `json:"strategy,omitempty"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
	DurMs  int64  `json:"dur_ms"`
	Open   bool   `json:"open"`
}

type flowRec struct {
	mu      sync.Mutex
	f       Flow
	start   time.Time
	up, dwn atomic.Int64
}

func (f *flowRec) set(path, why, strat string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.f.Path, f.f.Why, f.f.Strat = path, why, strat
	f.mu.Unlock()
}

func (f *flowRec) name(n string) {
	if f == nil || n == "" {
		return
	}
	f.mu.Lock()
	f.f.Host = n
	f.mu.Unlock()
}

type flowLog struct {
	mu   sync.Mutex
	max  int
	next uint64
	recs []*flowRec
}

func (l *flowLog) start(conn net.Conn, host, port string) *flowRec {
	cl := ""
	if a := conn.RemoteAddr(); a != nil {
		cl = a.String()
		if h, _, err := net.SplitHostPort(cl); err == nil {
			cl = h
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next++
	f := &flowRec{start: time.Now(), f: Flow{ID: l.next, T: time.Now().Unix(), Client: cl, Host: host, Port: port, Path: "?", Open: true}}
	l.recs = append(l.recs, f)
	if l.max == 0 {
		l.max = 400
	}
	if len(l.recs) > l.max {
		// выкидываем самые старые закрытые
		keep := l.recs[:0]
		drop := len(l.recs) - l.max
		for _, r := range l.recs {
			r.mu.Lock()
			open := r.f.Open
			r.mu.Unlock()
			if drop > 0 && !open {
				drop--
				continue
			}
			keep = append(keep, r)
		}
		clear(l.recs[len(keep):])
		l.recs = keep
	}
	return f
}

func (l *flowLog) end(f *flowRec) {
	f.mu.Lock()
	f.f.Open = false
	f.f.DurMs = time.Since(f.start).Milliseconds()
	f.mu.Unlock()
}

// Flows — последние соединения через МАЯК, новые первыми.
func (r *Router) Flows() []Flow {
	r.flows.mu.Lock()
	recs := append([]*flowRec(nil), r.flows.recs...)
	r.flows.mu.Unlock()
	out := make([]Flow, 0, len(recs))
	for i := len(recs) - 1; i >= 0; i-- {
		f := recs[i]
		f.mu.Lock()
		v := f.f
		if v.Open {
			v.DurMs = time.Since(f.start).Milliseconds()
		}
		f.mu.Unlock()
		v.Up, v.Down = f.up.Load(), f.dwn.Load()
		out = append(out, v)
	}
	return out
}

// countConn считает байты приложения (для ленты), не меняя поведения соединения.
type countConn struct {
	net.Conn
	f *flowRec
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.f.up.Add(int64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.f.dwn.Add(int64(n))
	return n, err
}

func (c *countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// SetUserTunnel — сайты, которые пользователь сам пустил через туннель (из панели).
// Меняется на лету, без перезапуска.
func (r *Router) SetUserTunnel(list []string) {
	ms := parseMatchers(list)
	r.userTun.Store(&ms)
}

// UserTunnel — текущий список из панели.
func (r *Router) userTunnel() []matcher {
	if p := r.userTun.Load(); p != nil {
		return *p
	}
	return nil
}

func (r *Router) isTunnel(names ...string) (bool, string) {
	if match(r.tun, names...) {
		return true, "список туннеля"
	}
	if match(r.userTunnel(), names...) {
		return true, "мои добавления"
	}
	return false, ""
}

// InTunnelList — проверка для панели: пойдёт ли имя/адрес в туннель по спискам.
func (r *Router) InTunnelList(name string) (bool, string) {
	return r.isTunnel(strings.ToLower(name))
}
