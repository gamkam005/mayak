package sub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/asn"
)

// engine — движок для узла id ("" = текущий: ручной выбор или лучший живой).
func (p *Pool) engine(id string) (*Engine, string) {
	p.mu.Lock()
	if id == "" {
		id = p.selected
		if id == "" || p.nodes[id] == nil {
			id = ""
			if p.active != "" && p.res[p.active] != nil && p.res[p.active].OK {
				id = p.active
			} else if len(p.alive) > 0 {
				id = p.alive[0]
			}
		}
	}
	if id == "" {
		p.mu.Unlock()
		return nil, ""
	}
	if e := p.engines[id]; e != nil {
		p.active = id
		p.mu.Unlock()
		return e, id
	}
	n := p.nodes[id]
	p.mu.Unlock()
	if n == nil {
		return nil, ""
	}
	e, err := p.newEngine(context.Background(), n)
	if err != nil {
		p.fail(id, err)
		return nil, ""
	}
	p.mu.Lock()
	if old := p.engines[id]; old != nil {
		_ = e.Close()
		e = old
	} else {
		p.engines[id] = e
	}
	if p.active != id {
		p.opt.Logf("подписки: активный сервер %s (%s %s:%d)", n.Name, n.Proto, n.Host, n.Port)
	}
	p.active = id
	p.mu.Unlock()
	return e, id
}

// fail — неудача соединения через сервер. Правило: сразу, вне очереди, ещё
// 2 настоящих запроса через сервер; если ни один не дал нормального ответа —
// сервер выпадает (и трафик уходит на следующий живой), иначе остаётся.
func (p *Pool) fail(id string, err error) {
	p.mu.Lock()
	r := p.res[id]
	if r == nil {
		r = &Result{ID: id}
		p.res[id] = r
	}
	r.Fails++
	n := p.nodes[id]
	if n == nil || p.verifying[id] || time.Since(p.verified[id]) < verifyCooldown {
		p.mu.Unlock()
		return
	}
	p.verifying[id] = true
	p.mu.Unlock()
	go p.verify(id, n, err)
}

// verifyCooldown — не переспрашивать сервер чаще: он только что ответил.
const verifyCooldown = 15 * time.Second

func (p *Pool) verify(id string, n *Node, cause error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*p.opt.ProbeTimeout+10*time.Second)
	defer cancel()
	r := &Result{ID: id, Checked: time.Now()}
	p.probeNode(ctx, n, r, 1, true) // ровно 2 запроса (и 2 загрузки, если первая встала)
	p.mu.Lock()
	delete(p.verifying, id)
	if p.nodes[id] == nil {
		p.mu.Unlock()
		return
	}
	p.verified[id] = time.Now()
	old := p.res[id]
	if r.OK {
		if old != nil {
			old.OK, old.Delay, old.Err, old.Fails, old.Checked = true, r.Delay, "", 0, r.Checked
			old.IP, old.Info = r.IP, r.Info
			if r.DL != nil {
				old.DL = r.DL
			}
			old.Status = statusOf(old)
		} else {
			p.res[id] = r
		}
		if r.Status == StatusFrozen {
			p.rankLocked() // замороженный уходит в конец, трафик — на рабочий
		}
		snap := p.snapshotSaveLocked()
		p.mu.Unlock()
		p.writeSave(snap)
		return
	}
	if old == nil {
		old = &Result{ID: id}
		p.res[id] = old
	}
	wasOK := old.OK
	old.OK, old.Err, old.Checked = false, r.Err, r.Checked
	old.Status = statusOf(old)
	if wasOK || p.active == id || p.selected == id {
		p.opt.Logf("подписки: сервер %s выпал: сбой (%s), 2 проверки вне очереди без ответа (%s)", p.label(id), shortErr(cause), r.Err)
	}
	if p.active == id {
		p.active = ""
	}
	if p.selected == id {
		p.dropSelectedLocked(fmt.Sprintf("выбранный вручную сервер %s не отвечает (%s)", p.label(id), r.Err))
	}
	p.rankLocked()
	snap := p.snapshotSaveLocked()
	needKick := len(p.alive) < 3
	p.mu.Unlock()
	p.writeSave(snap)
	if needKick {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

func (p *Pool) good(id string) {
	p.mu.Lock()
	if r := p.res[id]; r != nil {
		r.Fails = 0
	}
	p.mu.Unlock()
}

// Ready — есть ли живой сервер.
func (p *Pool) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.alive) > 0 || (p.selected != "" && p.nodes[p.selected] != nil)
}

// Dial — TCP до target через лучший сервер.
func (p *Pool) Dial(ctx context.Context, target string) (net.Conn, error) {
	p.lastUse.Store(time.Now().Unix())
	e, _ := p.engine("")
	if e == nil {
		p.Kick()
		return nil, errors.New("подписки: нет живых серверов")
	}
	return e.Dial(ctx, target)
}

// Handle — для маршрутизатора: трафик приложения через сервер из подписки.
// Если сервер не вернул ни байта — считаем неудачей, после трёх подряд
// переключаемся на следующий.
func (p *Pool) Handle(conn net.Conn, target string) {
	defer conn.Close()
	p.lastUse.Store(time.Now().Unix())
	e, id := p.engine("")
	if e == nil {
		p.Kick()
		return
	}
	// HIGH-01 / HIGH-02: общий таймер простоя по активности обоих направлений +
	// независимый сторож, закрывающий оба соединения и отменяющий ctx (не полагаясь на
	// пустые SetDeadline внутри Xray cnc.Connection).
	const (
		handleIdleTimeout = 5 * time.Minute
		halfCloseGrace    = 5 * time.Second
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, err := e.DialProbe(ctx, target)
	if err != nil {
		p.fail(id, err)
		return
	}
	defer up.Close()
	got, err := relayConn(conn, up, cancel, handleIdleTimeout, halfCloseGrace)
	if got > 0 {
		p.good(id)
	} else {
		if err == nil {
			err = io.EOF
		}
		p.fail(id, err)
	}
}

// Kick — попросить фоновую проверку.
func (p *Pool) Kick() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// Run — фоновый цикл: первая проверка, затем лёгкие перепроверки живых и
// редкие полные прогоны. В режиме Lazy (резерв) спит, если пулом не пользуются.
func (p *Pool) Run(ctx context.Context, firstDelay time.Duration) {
	p.rebuild(ctx, false)
	p.mu.Lock()
	p.rankLocked()
	fresh := len(p.alive) > 0 && time.Since(p.lastFull) < p.Config().Recheck
	haveNodes := len(p.nodes) > 0
	p.mu.Unlock()
	if !fresh {
		select {
		case <-ctx.Done():
			return
		case <-time.After(firstDelay):
		case <-p.kick:
		}
		_ = p.check(ctx, false, haveNodes)
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			p.closeAll()
			return
		case <-p.kick:
			p.mu.Lock()
			lastRun := p.lastRun
			p.mu.Unlock()
			if time.Since(lastRun) > 20*time.Second {
				_ = p.Check(ctx, false)
			}
		case <-t.C:
			used := time.Since(time.Unix(p.lastUse.Load(), 0)) < time.Hour
			if p.opt.Lazy && !used {
				continue
			}
			p.mu.Lock()
			n, lastRun, lastFull := len(p.alive), p.lastRun, p.lastFull
			p.mu.Unlock()
			cfg := p.Config()
			switch {
			case n < 3 && time.Since(lastRun) > 5*time.Minute, time.Since(lastFull) > cfg.Refresh, p.sourcesDue():
				// подписки, у которых истёк их период, перекачаются (fetchOne)
				_ = p.Check(ctx, false)
			case time.Since(lastRun) > cfg.Recheck:
				p.Recheck(ctx)
			}
		}
	}
}

func (p *Pool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, e := range p.engines {
		_ = e.Close()
		delete(p.engines, id)
	}
}

// Select — ручной выбор сервера ("" = автоматически лучший).
func (p *Pool) Select(id string) {
	p.mu.Lock()
	p.selected = id
	p.active = "" // и ручной выбор, и возврат к автовыбору — сразу на новый сервер
	if id != "" {
		p.notice = ""
		p.opt.Logf("подписки: выбран вручную %s", p.label(id))
	} else {
		p.opt.Logf("подписки: автовыбор сервера")
	}
	snap := p.snapshotSaveLocked()
	p.mu.Unlock()
	p.writeSave(snap)
}

// Pin — закрепить сервер: проверяется всегда и стоит первым среди живых.
func (p *Pool) Pin(id string, on bool) {
	p.mu.Lock()
	if on {
		p.pinned[id] = true
	} else {
		delete(p.pinned, id)
	}
	p.rankLocked()
	snap := p.snapshotSaveLocked()
	p.mu.Unlock()
	p.writeSave(snap)
}

// Speed — замер скорости через сервер id (по кнопке): загрузка до 3 МБ одним
// соединением; заодно обновляет статус загрузки (качает/медленный/заморожен).
func (p *Pool) Speed(ctx context.Context, id, url string) (float64, error) {
	d, err := p.SpeedTest(ctx, id, url, FreezeLarge)
	if err != nil {
		return 0, err
	}
	if d.Bytes == 0 {
		return 0, errors.New(d.Err)
	}
	return d.Mbps, nil
}

// SpeedTest — то же с полным итогом.
func (p *Pool) SpeedTest(ctx context.Context, id, url string, target int64) (DL, error) {
	p.mu.Lock()
	n := p.nodes[id]
	p.mu.Unlock()
	if n == nil {
		return DL{}, errors.New("нет такого сервера")
	}
	var d DL
	ip := p.resolve(ctx, n.Host)
	if p.dlFn != nil {
		d = p.dlFn(ctx, n, target)
	} else {
		e, err := p.newEngine(ctx, n)
		if err != nil {
			return DL{}, err
		}
		defer e.Close()
		if url == "" {
			url = freezeURL(p.opt.FreezeURL, target)
		}
		var delay time.Duration
		p.mu.Lock()
		if r := p.res[id]; r != nil {
			delay = time.Duration(r.Delay) * time.Millisecond
		}
		p.mu.Unlock()
		fw := firstWait(delay)
		d = dlTest(ctx, e.DialProbe, url, target, stallTimeout, fw, fw+15*time.Second)
	}
	in := asn.LookupString(ip)
	p.mu.Lock()
	if r := p.res[id]; r != nil {
		if d.Mbps > 0 {
			r.Speed = d.Mbps
		}
		r.DL, r.IP, r.Info = &d, ip, in
		r.Status = statusOf(r)
		p.rankLocked()
	}
	p.addHistLocked(HistEntry{DL: d, Node: id, Name: n.Name, IP: ip, ASN: in.ASN, Kind: "button"})
	snap := p.snapshotSaveLocked()
	p.mu.Unlock()
	p.writeSave(snap)
	return d, nil
}

// NodeView — для панели.
type NodeView struct {
	Node
	Result
	Pinned   bool `json:"pinned"`
	Active   bool `json:"active"`
	Selected bool `json:"selected"`
}

// Snapshot — состояние для панели и приложения.
type Snapshot struct {
	Notice   string        `json:"notice,omitempty"`
	NoticeAt time.Time     `json:"notice_at,omitempty"`
	Config   ConfigView    `json:"config"`
	Total    int           `json:"total"`
	Alive    int           `json:"alive"`
	Working  int           `json:"working"` // из живых: загрузка 256 КБ прошла
	Slow     int           `json:"slow"`
	Frozen   int           `json:"frozen"`
	Untested int           `json:"untested"` // живые без теста загрузки
	Active   *NodeView     `json:"active,omitempty"`
	Selected string        `json:"selected"`
	Checking bool          `json:"checking"`
	Progress string        `json:"progress,omitempty"`
	LastRun  time.Time     `json:"last_run"`
	Sources  []sourceState `json:"sources"`
	Nodes    []NodeView    `json:"nodes"`
}

func (p *Pool) view(id string) NodeView {
	v := NodeView{Node: *p.nodes[id], Pinned: p.pinned[id], Active: id == p.active, Selected: id == p.selected}
	if r := p.res[id]; r != nil {
		v.Result = *r
	}
	v.Result.ID = id
	return v
}

func (p *Pool) Snapshot() Snapshot { return p.snapshot(false) }

// SnapshotAll — для панели: ещё и мёртвые/непроверенные (до 1000).
func (p *Pool) SnapshotAll() Snapshot { return p.snapshot(true) }

func (p *Pool) snapshot(all bool) Snapshot {
	cfg := p.Config()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Snapshot{Total: len(p.nodes), Alive: len(p.alive), Selected: p.selected, Checking: p.checking.Load(),
		Progress: p.progress.Load().(string), LastRun: p.lastRun, Notice: p.notice, NoticeAt: p.noticeAt,
		Config: cfg.view()}
	for _, id := range p.alive {
		switch p.res[id].Status {
		case StatusWorking:
			s.Working++
		case StatusSlow:
			s.Slow++
		case StatusFrozen:
			s.Frozen++
		default:
			s.Untested++
		}
	}
	for _, src := range p.srcs {
		c := *src
		c.URL = Mask(c.URL)
		if d := p.ivl[c.ID]; d > 0 {
			c.UpdateHours = d.Hours()
		}
		c.Refresh = p.srcRefreshLocked(c.ID, cfg).String()
		s.Sources = append(s.Sources, c)
	}
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] && p.nodes[id] != nil {
			seen[id] = true
			s.Nodes = append(s.Nodes, p.view(id))
		}
	}
	for _, id := range p.alive {
		add(id)
	}
	for id := range p.pinned {
		add(id)
	}
	if p.selected != "" {
		add(p.selected)
	}
	if all {
		for _, id := range p.order {
			if len(s.Nodes) >= 1000 {
				break
			}
			if p.res[id] != nil {
				add(id)
			}
		}
		for _, id := range p.order {
			if len(s.Nodes) >= 1000 {
				break
			}
			add(id)
		}
	}
	if p.active != "" && p.nodes[p.active] != nil {
		v := p.view(p.active)
		s.Active = &v
	}
	return s
}

// Links — живые серверы в виде подписки (для «mayak picker»).
func (p *Pool) Links() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, id := range p.alive {
		if l := p.nodes[id].Link; l != "" { // узлы из Xray JSON ссылки не имеют
			out = append(out, l)
		}
	}
	return out
}

// relayConn проксирует conn <-> up с общим таймером простоя (HIGH-02) и
// независимым сторожем завершения, который отменяет ctx и закрывает оба соединения
// без опоры на SetDeadline у Xray cnc.Connection (HIGH-01).
func relayConn(conn, up net.Conn, cancel context.CancelFunc, idle, grace time.Duration) (int64, error) {
	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())
	var halfAt atomic.Int64

	done := make(chan struct{})
	wdDone := make(chan struct{})
	go func() {
		defer close(wdDone)
		step := min(idle/4, grace/2)
		if step < 25*time.Millisecond {
			step = 25 * time.Millisecond
		}
		if step > time.Second {
			step = time.Second
		}
		tk := time.NewTicker(step)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-tk.C:
				if h := halfAt.Load(); h != 0 && now.Sub(time.Unix(0, h)) >= grace {
					if cancel != nil {
						cancel()
					}
					_ = up.Close()
					_ = conn.Close()
					return
				}
				if now.Sub(time.Unix(0, lastAct.Load())) >= idle {
					if cancel != nil {
						cancel()
					}
					_ = up.Close()
					_ = conn.Close()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = copyTrack(up, conn, &lastAct)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		halfAt.CompareAndSwap(0, time.Now().UnixNano())
	}()
	got, err := copyTrack(conn, up, &lastAct)
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = conn.Close()
	}
	halfAt.CompareAndSwap(0, time.Now().UnixNano())
	wg.Wait()
	close(done)
	<-wdDone
	return got, err
}

func copyTrack(dst, src net.Conn, lastAct *atomic.Int64) (int64, error) {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			lastAct.Store(time.Now().UnixNano())
			w, werr := dst.Write(buf[:n])
			if w > 0 {
				lastAct.Store(time.Now().UnixNano())
				total += int64(w)
			}
			if werr != nil {
				return total, werr
			}
			if w != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}
