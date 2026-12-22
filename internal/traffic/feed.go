package traffic

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"mayak/internal/asn"
	"mayak/internal/ros"
	"mayak/internal/route"
)

// Пути соединения в ленте.
const (
	PathTunnel = "tunnel" // через МАЯК, туннелем
	PathBypass = "bypass" // через МАЯК, напрямую с обходом DPI
	PathMayak  = "mayak"  // через МАЯК (подробности неизвестны)
	PathDirect = "direct" // через МАЯК, напрямую без хитростей
	PathMiss   = "miss"   // мимо МАЯКа
	PathFail   = "fail"   // МАЯК не смог открыть
)

// Row — строка ленты: одно устройство × сайт × порт × путь (соединения сгруппированы).
type Row struct {
	Key        string `json:"key"`
	Client     string `json:"client"`
	ClientName string `json:"client_name,omitempty"`
	Host       string `json:"host,omitempty"` // имя (DNS-кэш роутера, SNI)
	IP         string `json:"ip,omitempty"`
	Port       string `json:"port"`
	Proto      string `json:"proto"`
	Path       string `json:"path"`
	Why        string `json:"why,omitempty"`
	N          int    `json:"n"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Suspect    string `json:"suspect,omitempty"` // «похоже на блокировку»: почему
	Owner      string `json:"owner,omitempty"`   // владелец IP (AS)
	Listed     string `json:"listed,omitempty"`  // в каком списке роутера адрес: mayak-dst | mayak-user
	Mine       bool   `json:"mine,omitempty"`    // уже в «Моих добавлениях»
	Last       int64  `json:"last"`
	Live       bool   `json:"live"`
}

// Device — устройство для фильтра.
type Device struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
	N    int    `json:"n"`
}

// FeedSnap — ответ /api/traffic.
type FeedSnap struct {
	API     APIState `json:"api"`
	Rows    []Row    `json:"rows"`
	Devices []Device `json:"devices"`
	Routes  []Route  `json:"routes"`
	T       int64    `json:"t"`
}

// APIState — состояние связи с роутером.
type APIState struct {
	On       bool   `json:"on"` // API настроен
	OK       bool   `json:"ok"`
	Identity string `json:"identity,omitempty"`
	Err      string `json:"err,omitempty"`
	Socks    bool   `json:"socksify,omitempty"` // роутер шлёт в МАЯК через socksify (клиент не виден в МАЯКе)
	FWD      string `json:"fwd,omitempty"`
	Sync     string `json:"sync,omitempty"`
}

type ipSet struct {
	nets  []*net.IPNet
	exact map[string]bool
}

func (s *ipSet) add(a string) {
	if s.exact == nil {
		s.exact = map[string]bool{}
	}
	if _, n, err := net.ParseCIDR(a); err == nil {
		if ones, bits := n.Mask.Size(); ones == bits {
			s.exact[n.IP.String()] = true
		} else {
			s.nets = append(s.nets, n)
		}
		return
	}
	if ip := net.ParseIP(a); ip != nil {
		s.exact[ip.String()] = true
	}
}

func (s *ipSet) has(ip string) bool {
	if s == nil {
		return false
	}
	if s.exact[ip] {
		return true
	}
	p := net.ParseIP(ip)
	for _, n := range s.nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// Feed — собирает ленту. Роутер опрашивается только пока вкладку кто-то смотрит.
type Feed struct {
	R       *Router // nil — API не настроен: только соединения через МАЯК
	Flows   func() []route.Flow
	Store   *Store
	OwnIPs  []string     // адреса контейнера (куда роутер делает dst-nat)
	Gateway string       // адрес роутера со стороны контейнера (от него идут соединения socksify)
	OwnNets []*net.IPNet // сеть контейнеров: соединения соседних контейнеров не показываем
	Now     func() time.Time

	mu        sync.Mutex
	rows      map[string]*Row
	lastPoll  time.Time
	pollErr   string
	names     map[string]string    // ip → имя из DNS-кэша
	namesSeen map[string]time.Time // когда имя было в кэше: держим час после истечения TTL
	namesAt   time.Time
	leases    map[string]string // ip → имя устройства
	leasesAt  time.Time
	dst       *ipSet
	user      *ipSet
	clients   *ipSet
	rtrAddrs  map[string]bool
	listsAt   time.Time
	prevRepl  map[string]int64 // id соединения → repl-bytes на прошлом опросе
	prevOrig  map[string]int64 // id соединения → orig-bytes на прошлом опросе
	stuck     map[string]int
	socks     bool
	syncMsg   string
}

func (f *Feed) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// Invalidate — списки роутера изменились (добавили/убрали маршрут): перечитать на следующем опросе.
func (f *Feed) Invalidate() {
	f.mu.Lock()
	f.listsAt = time.Time{}
	f.mu.Unlock()
}

// SetSyncMsg — итог последней синхронизации (для панели).
func (f *Feed) SetSyncMsg(s string) {
	f.mu.Lock()
	f.syncMsg = s
	f.mu.Unlock()
}

func public(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && !(p.IsPrivate() || p.IsLoopback() || p.IsUnspecified() || p.IsMulticast() || p.IsLinkLocalUnicast())
}

func private(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && (p.IsPrivate() || p.IsLinkLocalUnicast())
}

// suspect — «похоже на блокировку» для соединения мимо МАЯКа.
func suspect(k ros.Conntrack, stuck int) string {
	web := k.DstPort == "443" || k.DstPort == "80"
	switch {
	case k.Proto == "tcp" && web && (k.TCPState == "syn-sent" || (k.ReplPkts == 0 && k.OrigPkts >= 2)):
		return "сервер не отвечает на подключение"
	case k.Proto == "udp" && k.DstPort == "443" && k.ReplPkts == 0 && k.OrigPkts >= 3:
		return "QUIC без ответа"
	case k.Proto == "tcp" && k.DstPort == "443" && k.OrigBytes >= 400 && k.ReplBytes < 400 && k.ReplPkts <= 3 && (k.TCPState == "close" || k.TCPState == "time-wait" || k.TCPState == "fin-wait" || k.TCPState == "close-wait" || k.TCPState == "last-ack"):
		// приветствие ушло, а в ответ — только SYN-ACK и сброс: ни ServerHello, ни сертификата
		return "оборвалось сразу после приветствия (похоже на ТСПУ)"
	case k.Proto == "tcp" && web && stuck >= 2 && k.ReplBytes >= 12000 && k.ReplBytes <= 30000:
		return "поток встал на ~16 КБ (заморозка ТСПУ)"
	}
	return ""
}

func (f *Feed) refreshAux() {
	now := f.now()
	if f.R == nil {
		return
	}
	if now.Sub(f.namesAt) > 15*time.Second {
		_ = f.R.Do(func(c *ros.Conn) error {
			dc, err := c.DNSCache()
			if err != nil {
				return err
			}
			cname := map[string]string{} // цель → исходное имя
			names := f.names
			if names == nil || f.namesSeen == nil {
				names, f.namesSeen = map[string]string{}, map[string]time.Time{}
			}
			for _, e := range dc {
				if e.Type == "CNAME" {
					cname[strings.ToLower(e.Data)] = strings.ToLower(e.Name)
				}
			}
			for _, e := range dc {
				if e.Type == "A" || e.Type == "AAAA" || e.Type == "" {
					n := strings.ToLower(e.Name)
					for i := 0; i < 5; i++ { // к имени, которое спросил клиент
						if p, ok := cname[n]; ok {
							n = p
						} else {
							break
						}
					}
					if ip := net.ParseIP(e.Data); ip != nil {
						names[ip.String()] = n
						f.namesSeen[ip.String()] = now
					}
				}
			}
			for ip, t := range f.namesSeen { // соединения живут дольше TTL записей кэша
				if now.Sub(t) > time.Hour {
					delete(names, ip)
					delete(f.namesSeen, ip)
				}
			}
			f.names = names
			return nil
		})
		f.namesAt = now
	}
	if now.Sub(f.leasesAt) > 60*time.Second {
		_ = f.R.Do(func(c *ros.Conn) error {
			ls, err := c.Leases()
			if err != nil {
				return err
			}
			m := map[string]string{}
			for _, l := range ls {
				n := l.Comment
				if n == "" {
					n = l.HostName
				}
				if n != "" {
					m[l.Address] = n
				}
			}
			f.leases = m
			return nil
		})
		f.leasesAt = now
	}
	if now.Sub(f.listsAt) > 60*time.Second {
		_ = f.R.Do(func(c *ros.Conn) error {
			load := func(list string) *ipSet {
				s := &ipSet{}
				es, err := c.AddressList(list)
				if err != nil {
					return s
				}
				for _, e := range es {
					s.add(e.Address)
				}
				return s
			}
			f.dst, f.user, f.clients = load("mayak-dst"), load(ros.UserList), load("mayak_client")
			if as, err := c.RouterAddresses(); err == nil {
				f.rtrAddrs = map[string]bool{}
				for _, a := range as {
					f.rtrAddrs[a] = true
				}
			}
			return nil
		})
		f.listsAt = now
	}
}

// skipSrc — соединения самого роутера и контейнеров.
func (f *Feed) skipSrc(ip string) bool {
	if f.isOwn(ip) || f.rtrAddrs[ip] {
		return true
	}
	p := net.ParseIP(ip)
	for _, n := range f.OwnNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func (f *Feed) isOwn(ip string) bool {
	for _, o := range f.OwnIPs {
		if o == ip {
			return true
		}
	}
	return false
}

// flowIndex: клиент|имя → последний путь МАЯКа.
type flowHit struct {
	path, why string
}

func flowPath(p string) string {
	switch p {
	case "tunnel":
		return PathTunnel
	case "bypass":
		return PathBypass
	case "direct":
		return PathDirect
	case "fail":
		return PathFail
	}
	return PathMayak
}

func (f *Feed) poll() {
	now := f.now()
	var flows []route.Flow
	if f.Flows != nil {
		flows = f.Flows()
	}
	byName := map[string]flowHit{} // client|host
	byHost := map[string]flowHit{} // host (для socksify, где клиент — роутер)
	gwFlows := 0
	for i := len(flows) - 1; i >= 0; i-- { // от старых к новым: новые перезапишут
		fl := flows[i]
		h := flowHit{flowPath(fl.Path), fl.Why}
		byName[fl.Client+"|"+strings.ToLower(fl.Host)] = h
		byHost[strings.ToLower(fl.Host)] = h
		if f.Gateway != "" && fl.Client == f.Gateway {
			gwFlows++
		}
	}
	seen := map[string]bool{}
	upsert := func(r Row) {
		r.Key = r.Client + "|" + r.Proto + "|" + firstNonEmpty(r.Host, r.IP) + "|" + r.Port + "|" + r.Path
		seen[r.Key] = true
		old := f.rows[r.Key]
		if old == nil || old.Last < now.Unix()-1 || !old.Live {
			cp := r
			cp.Live = true
			f.rows[r.Key] = &cp
			return
		}
		old.N += r.N
		old.Up += r.Up
		old.Down += r.Down
		if old.Suspect == "" {
			old.Suspect = r.Suspect
		}
		if old.IP == "" {
			old.IP = r.IP
		}
	}
	if f.rows == nil {
		f.rows = map[string]*Row{}
	}
	// живые строки этого опроса собираем заново
	for _, r := range f.rows {
		if r.Live {
			r.Live = false
			r.N, r.Up, r.Down = 0, 0, 0
			r.Last = now.Unix() - 2 // пометка «из прошлого опроса»
		}
	}
	apiOK := false
	if f.R != nil {
		f.refreshAux()
		var conns []ros.Conntrack
		err := f.R.Do(func(c *ros.Conn) error {
			var e error
			conns, e = c.Connections()
			return e
		})
		if err != nil {
			f.pollErr = err.Error()
		} else {
			f.pollErr = ""
			apiOK = true
			natSeen := false
			stuck := map[string]int{}
			prev, prevO := map[string]int64{}, map[string]int64{}
			for _, k := range conns {
				if !private(k.Src) || !public(k.Dst) || f.skipSrc(k.Src) || (k.Proto != "tcp" && k.Proto != "udp") {
					continue
				}
				if k.Proto == "udp" && (k.DstPort == "53" || k.DstPort == "123") {
					continue
				}
				prev[k.ID] = k.ReplBytes
				prevO[k.ID] = k.OrigBytes
				// «заморозка»: ответы встали, а клиент продолжает слать (ждёт данных);
				// простаивающее keep-alive соединение (ни туда, ни обратно) — не блокировка
				if p, ok := f.prevRepl[k.ID]; ok && p == k.ReplBytes && k.TCPState == "established" && k.OrigBytes > f.prevOrig[k.ID] {
					stuck[k.ID] = f.stuck[k.ID] + 1
				}
				name := f.names[k.Dst]
				r := Row{Client: k.Src, ClientName: f.leases[k.Src], Host: name, IP: k.Dst, Port: k.DstPort, Proto: k.Proto,
					N: 1, Up: k.OrigBytes, Down: k.ReplBytes, Last: now.Unix()}
				switch {
				case f.isOwn(k.ReplySrc):
					natSeen = true
					r.Path = PathMayak
					if h, ok := byName[k.Src+"|"+name]; ok && name != "" {
						r.Path, r.Why = h.path, h.why
					} else if h, ok := byName[k.Src+"|"+k.Dst]; ok { // без SNI МАЯК видит только адрес
						r.Path, r.Why = h.path, h.why
					}
				case k.Proto == "tcp" && (k.DstPort == "443" || k.DstPort == "80") && f.socks &&
					(f.dst.has(k.Dst) || f.user.has(k.Dst)) && (len(f.clients.exact)+len(f.clients.nets) == 0 || f.clients.has(k.Src)):
					r.Path, r.Why = PathMayak, "socksify по правилу роутера"
					if h, ok := byHost[name]; ok && name != "" {
						r.Path, r.Why = h.path, h.why
					}
				default:
					r.Path = PathMiss
					r.Suspect = suspect(k, stuck[k.ID])
				}
				if f.user.has(k.Dst) {
					r.Listed = ros.UserList
				} else if f.dst.has(k.Dst) {
					r.Listed = "mayak-dst"
				}
				upsert(r)
			}
			f.prevRepl, f.prevOrig, f.stuck = prev, prevO, stuck
			// socksify: в МАЯК приходят соединения от самого роутера, dst-nat не видно
			f.socks = !natSeen && gwFlows > 0
		}
	}
	if !apiOK {
		// без API: только то, что прошло через сам МАЯК
		for _, fl := range flows {
			if !fl.Open && now.Unix()-fl.T > 120 {
				continue
			}
			r := Row{Client: fl.Client, Host: fl.Host, Port: fl.Port, Proto: "tcp", Path: flowPath(fl.Path), Why: fl.Why,
				N: 1, Up: fl.Up, Down: fl.Down, Last: now.Unix()}
			if net.ParseIP(fl.Host) != nil {
				r.IP, r.Host = fl.Host, ""
			}
			upsert(r)
		}
	}
	// владелец IP и «уже добавлено»
	var mineDomains []string
	var mineIPs ipSet
	if f.Store != nil {
		for _, rt := range f.Store.List() {
			switch rt.Kind {
			case "domain":
				mineDomains = append(mineDomains, rt.Value)
			case "ip":
				mineIPs.add(rt.Value)
			}
		}
	}
	for k, r := range f.rows {
		if !seen[k] && now.Unix()-r.Last > 120 {
			delete(f.rows, k)
			continue
		}
		if r.Owner == "" && r.IP != "" {
			if in := asn.LookupString(r.IP); in.Name != "" {
				r.Owner = in.Name
			}
		}
		r.Mine = isMineCompiled(mineDomains, &mineIPs, r.Host, r.IP)
	}
	f.lastPoll = now
}

func isMineCompiled(domains []string, ips *ipSet, host, ip string) bool {
	if host != "" && len(domains) > 0 {
		h := strings.ToLower(host)
		for _, d := range domains {
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		}
	}
	if ip != "" && ips != nil && ips.has(ip) {
		return true
	}
	return false
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

var pathRank = map[string]int{PathFail: 0, PathBypass: 1, PathTunnel: 2, PathMayak: 3, PathDirect: 4, PathMiss: 5}

// Snapshot — лента; опрашивает роутер не чаще раза в 3 с.
func (f *Feed) Snapshot() FeedSnap {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.now().Sub(f.lastPoll) >= 3*time.Second {
		f.poll()
	}
	s := FeedSnap{T: f.now().Unix()}
	if f.R != nil {
		s.API.On = true
		s.API.Identity, s.API.Err = f.R.Status()
		s.API.OK = f.pollErr == ""
		if f.pollErr != "" {
			s.API.Err = f.pollErr
		}
		s.API.Socks = f.socks
		s.API.FWD = f.R.cfg.FWD
	}
	s.API.Sync = f.syncMsg
	devs := map[string]*Device{}
	for _, r := range f.rows {
		s.Rows = append(s.Rows, *r)
		d := devs[r.Client]
		if d == nil {
			d = &Device{IP: r.Client, Name: r.ClientName}
			devs[r.Client] = d
		}
		d.N++
	}
	// подозрительные мимо — сверху, потом свежие
	sort.SliceStable(s.Rows, func(i, j int) bool {
		a, b := s.Rows[i], s.Rows[j]
		if (a.Suspect != "") != (b.Suspect != "") {
			return a.Suspect != ""
		}
		if a.Live != b.Live {
			return a.Live
		}
		if a.Last != b.Last {
			return a.Last > b.Last
		}
		if pathRank[a.Path] != pathRank[b.Path] {
			return pathRank[a.Path] < pathRank[b.Path]
		}
		return a.Down > b.Down
	})
	if len(s.Rows) > 400 {
		// в большой сети строк «мимо» тысячи: сперва блокировки и всё, что идёт через МАЯК
		var sus, via, miss []Row
		for _, r := range s.Rows {
			switch {
			case r.Suspect != "":
				sus = append(sus, r)
			case r.Path != PathMiss:
				via = append(via, r)
			default:
				miss = append(miss, r)
			}
		}
		if len(sus) > 120 {
			sus = sus[:120]
		}
		if len(via) > 200 {
			via = via[:200]
		}
		out := append(append(sus, via...), miss...)
		s.Rows = out[:min(400, len(out))]
	}
	for _, d := range devs {
		s.Devices = append(s.Devices, *d)
	}
	sort.Slice(s.Devices, func(i, j int) bool { return s.Devices[i].N > s.Devices[j].N })
	if f.Store != nil {
		s.Routes = f.Store.List()
	}
	if s.Rows == nil {
		s.Rows = []Row{}
	}
	if s.Routes == nil {
		s.Routes = []Route{}
	}
	return s
}
