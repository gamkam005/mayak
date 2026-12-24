package traffic

// Раздел «Настройки → Маршруты через МАЯК» на MikroTik.
//
// Через МАЯК идёт то, что есть в списках роутера:
//   mayak-dst   — базовый список (подсети, IP и FQDN-записи), плюс базовые DNS-записи FWD,
//                 наполняющие mayak-dst / via-mayak;
//   mayak-user  — «Мои добавления» (источник правды — user-routes.json, синхронизация Sync).
// Перед первым изменением базового списка его снимок сохраняется в mayak-dst.default.json
// рядом с user-routes.json — к нему возвращает «Сбросить базовый список».

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mayak/internal/ros"
)

// Mikrotik — списки маршрутов на MikroTik через API RouterOS.
type Mikrotik struct {
	mu      sync.Mutex
	R       *Router // nil — API роутера не настроен
	Store   *Store
	Dir     string
	Kick    func() // запустить синхронизацию mayak-user
	Logf    func(string, ...any)
	LoadErr bool
}

func (m *Mikrotik) logf(f string, a ...any) {
	if m.Logf != nil {
		m.Logf(f, a...)
	}
}

func (m *Mikrotik) kick() {
	if m.Kick != nil {
		m.Kick()
	}
}

func (m *Mikrotik) snapshotPath() string { return filepath.Join(m.Dir, "mayak-dst.default.json") }

type baseSnap struct {
	List []snapAddr `json:"list"`
	DNS  []snapDNS  `json:"dns"`
}

type snapAddr struct {
	Address string `json:"address"`
	Comment string `json:"comment,omitempty"`
}

type snapDNS struct {
	Name     string `json:"name"`
	Forward  string `json:"forward_to"`
	List     string `json:"address_list"`
	MatchSub bool   `json:"match_subdomain"`
	Comment  string `json:"comment,omitempty"`
}

// rosState — снимок списков роутера.
type rosState struct {
	dst, user []ros.ListEntry
	dns       []ros.StaticDNS
}

func (m *Mikrotik) readRouter() (*rosState, error) {
	if m.R == nil {
		return nil, errors.New("API роутера не настроен")
	}
	st := &rosState{}
	err := m.R.Do(func(c *ros.Conn) error {
		var err error
		if st.dst, err = c.AddressList(ros.BaseList); err != nil {
			return err
		}
		if st.user, err = c.AddressList(ros.UserList); err != nil {
			return err
		}
		st.dns, err = c.AllDNS()
		return err
	})
	return st, err
}

func normAddr(a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	if strings.HasSuffix(a, "/32") && !strings.Contains(a, ":") {
		a = strings.TrimSuffix(a, "/32")
	}
	return strings.TrimSuffix(a, ".")
}

func isFQDN(a string) bool {
	return net.ParseIP(a) == nil && !strings.Contains(a, "/") && ros.ValidDomain(a)
}

func baseComment(c string) string {
	c = strings.TrimSpace(c)
	if c == "" {
		return "базовый список"
	}
	return c
}

type collector struct {
	res ListResult
	idx map[string]int
}

func (c *collector) add(e ListEntry) {
	k := e.Kind + "|" + e.Value
	if i, ok := c.idx[k]; ok {
		cur := &c.res.Entries[i]
		cur.Origins = append(cur.Origins, e.Origin)
		if e.Source == "base" {
			cur.Source = "base"
		}
		if e.Note != "" && e.Note != "базовый список" && (cur.Note == "" || cur.Note == "базовый список" || e.Origin == "user-routes") {
			cur.Note = e.Note
		}
		cur.Applied = cur.Applied || e.Applied
		return
	}
	e.Origins = []string{e.Origin}
	c.idx[k] = len(c.res.Entries)
	c.res.Entries = append(c.res.Entries, e)
}

func (m *Mikrotik) collect(st *rosState, warn string) ListResult {
	c := &collector{res: ListResult{Platform: "mikrotik", Warning: warn}, idx: map[string]int{}}
	if m.R == nil {
		c.res.Platform = "local"
	}
	c.res.CanReset = m.R != nil
	if st != nil {
		for _, e := range st.dst {
			if e.Dynamic {
				continue
			}
			a := normAddr(e.Address)
			k := "ip"
			if isFQDN(a) {
				k = "domain"
			}
			c.add(ListEntry{Kind: k, Value: a, Source: "base", Origin: "mayak-dst", Note: baseComment(e.Comment), Applied: true})
		}
		for _, d := range st.dns {
			if ros.IsBaseDNS(d) && d.Name != "" && !strings.ContainsAny(d.Name, "*") {
				c.add(ListEntry{Kind: "domain", Value: d.Name, Source: "base", Origin: "dns", Note: baseComment(d.Comment), Applied: true})
			}
		}
	}
	inStore := map[string]bool{}
	if m.Store != nil && !m.LoadErr {
		for _, r := range m.Store.List() {
			inStore[r.Kind+"|"+r.Value] = true
			c.add(ListEntry{Kind: r.Kind, Value: r.Value, Source: "user", Origin: "user-routes", Note: r.Note, Applied: st != nil})
		}
	}
	if st != nil {
		for _, e := range st.user {
			if e.Dynamic || strings.HasPrefix(e.Comment, ros.CommentPrefix+" dns ") {
				continue
			}
			a := normAddr(e.Address)
			k := "ip"
			if isFQDN(a) {
				k = "domain"
			}
			if inStore[k+"|"+a] {
				continue
			}
			note := ""
			if !strings.HasPrefix(e.Comment, ros.CommentPrefix) {
				note = e.Comment // добавлено руками на роутере
			}
			c.add(ListEntry{Kind: k, Value: a, Source: "user", Origin: "mayak-user", Note: note, Applied: true})
		}
	}
	sortEntries(c.res.Entries)
	c.res.Entries = nonNil(c.res.Entries)
	c.res.Counts = countEntries(c.res.Entries)
	c.res.BaseSaved = fileExists(m.snapshotPath())
	return c.res
}

// List — все записи, идущие через МАЯК.
func (m *Mikrotik) List() (ListResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var st *rosState
	warn := ""
	if m.R != nil {
		var err error
		if st, err = m.readRouter(); err != nil {
			warn = "роутер недоступен по API: " + err.Error() + " — показаны только «Мои добавления»"
			st = nil
		}
	} else {
		warn = "API роутера не настроен — показаны только «Мои добавления» из user-routes.json"
	}
	if m.LoadErr {
		warn = strings.TrimSpace(warn + " не удалось прочитать user-routes.json")
	}
	return m.collect(st, warn), nil
}

func findEntry(res ListResult, kind, value string) *ListEntry {
	for i := range res.Entries {
		if res.Entries[i].Kind == kind && res.Entries[i].Value == value {
			return &res.Entries[i]
		}
	}
	return nil
}

func hasOrigin(e *ListEntry, o string) bool {
	for _, x := range e.Origins {
		if x == o {
			return true
		}
	}
	return false
}

// baseCommentFor — комментарий для записи mayak-dst.
func baseCommentFor(note string) string {
	if note = CleanNote(note); note != "" {
		return ros.BaseCommentPrefix + " " + note
	}
	return ros.BaseCommentPrefix + " панель"
}

func (m *Mikrotik) snapshotBaseLocked(st *rosState) error {
	if fileExists(m.snapshotPath()) {
		return nil
	}
	s := baseSnap{List: []snapAddr{}, DNS: []snapDNS{}}
	for _, e := range st.dst {
		if !e.Dynamic {
			s.List = append(s.List, snapAddr{Address: e.Address, Comment: e.Comment})
		}
	}
	for _, d := range st.dns {
		if ros.IsBaseDNS(d) {
			s.DNS = append(s.DNS, snapDNS{Name: d.Name, Forward: d.ForwardTo, List: d.AddressList, MatchSub: d.MatchSubdomain, Comment: d.Comment})
		}
	}
	b, _ := json.MarshalIndent(s, "", " ")
	return writeFileAtomic(m.snapshotPath(), append(b, '\n'), 0o644)
}

// removeBaseLocked убирает домен/адрес из mayak-dst и базовых FWD.
func removeBaseLocked(c *ros.Conn, st *rosState, value string) error {
	domains := map[string]bool{}
	if isFQDN(value) {
		domains[value] = true
	}
	for _, d := range st.dns {
		if ros.IsBaseDNS(d) && d.Name == value {
			if err := c.RemoveBaseFWD(d.ID); err != nil {
				return err
			}
		}
	}
	for _, e := range st.dst {
		a := normAddr(e.Address)
		if !e.Dynamic && a == value {
			if err := c.RemoveBaseAddress(e.ID); err != nil {
				return err
			}
			continue
		}
		if e.Dynamic {
			if n, ok := strings.CutPrefix(e.Comment, "created for "); ok {
				n = strings.ToLower(strings.TrimSuffix(n, "."))
				if domains[n] || (domains[value] && sameOrSub(n, value)) {
					_ = c.RemoveBaseAddress(e.ID)
				}
			}
		}
	}
	return nil
}

// removeUserRouterOnly убирает запись mayak-user, добавленную на роутере руками.
func removeUserRouterOnly(c *ros.Conn, st *rosState, value string) error {
	for _, e := range st.user {
		if !e.Dynamic && normAddr(e.Address) == value && !strings.HasPrefix(e.Comment, ros.CommentPrefix) {
			if err := c.RemoveManualUserEntry(e.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Mikrotik) result(msg string) (ListResult, string, error) {
	st, err := m.readRouter()
	warn := ""
	if err != nil {
		warn = "роутер недоступен по API: " + err.Error()
		st = nil
	}
	return m.collect(st, warn), msg, nil
}

// Add — новая своя запись («Мои добавления» → mayak-user).
func (m *Mikrotik) Add(kind, value, note string) (ListEntry, string, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return ListEntry{}, "", err
	}
	note = CleanNote(note)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Store == nil || m.LoadErr {
		return ListEntry{}, "", errors.New("user-routes.json недоступен")
	}
	var st *rosState
	if m.R != nil {
		st, _ = m.readRouter()
	}
	if findEntry(m.collect(st, ""), k, v) != nil {
		return ListEntry{}, "", fmt.Errorf("%w: %s", ErrDuplicate, v)
	}
	if _, err := m.Store.Add(k, v, note); err != nil {
		return ListEntry{}, "", err
	}
	m.kick()
	m.logf("маршруты: добавлено %s %s", k, v)
	msg := "добавлено в «Мои добавления»"
	if m.R != nil {
		msg += "; mayak-user на роутере обновится через пару секунд"
	}
	return ListEntry{Kind: k, Value: v, Source: "user", Note: note, Applied: m.R != nil}, msg, nil
}

// Edit меняет запись: свою — в user-routes.json (и mayak-user), базовую — в mayak-dst / DNS FWD.
func (m *Mikrotik) Edit(kind, value, newValue, note string) (ListEntry, string, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return ListEntry{}, "", err
	}
	note = CleanNote(note)
	nk, nv := k, v
	if strings.TrimSpace(newValue) != "" {
		if nk, nv, err = Normalize("", newValue); err != nil {
			return ListEntry{}, "", err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var st *rosState
	if m.R != nil {
		if st, err = m.readRouter(); err != nil {
			return ListEntry{}, "", fmt.Errorf("роутер недоступен по API: %w", err)
		}
	}
	cur := m.collect(st, "")
	e := findEntry(cur, k, v)
	if e == nil {
		return ListEntry{}, "", fmt.Errorf("%w: %s", ErrNotFound, v)
	}
	if nk != k || nv != v {
		if findEntry(cur, nk, nv) != nil {
			return ListEntry{}, "", fmt.Errorf("%w: %s", ErrDuplicate, nv)
		}
	}
	if e.Source == "base" {
		if err := m.snapshotBaseLocked(st); err != nil {
			return ListEntry{}, "", err
		}
		var fwd []snapDNS
		for _, d := range st.dns {
			if ros.IsBaseDNS(d) && d.Name == v {
				fwd = append(fwd, snapDNS{Name: d.Name, Forward: d.ForwardTo, List: d.AddressList, MatchSub: d.MatchSubdomain})
			}
		}
		inList := false
		for _, x := range st.dst {
			if !x.Dynamic && normAddr(x.Address) == v {
				inList = true
			}
		}
		err := m.R.Do(func(c *ros.Conn) error {
			if err := removeBaseLocked(c, st, v); err != nil {
				return err
			}
			if inList || len(fwd) == 0 {
				if err := c.AddBaseAddress(nv, baseCommentFor(note)); err != nil && !strings.Contains(err.Error(), "already have") {
					return err
				}
			}
			if nk == "domain" {
				for _, f := range fwd {
					if err := c.AddBaseFWD(nv, f.Forward, f.List, baseCommentFor(note), f.MatchSub); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return ListEntry{}, "", err
		}
		// если запись была ещё и своей — убрать старую, чтобы она не вернула прежнее значение
		if hasOrigin(e, "user-routes") && m.Store != nil {
			_, _ = m.Store.Remove(k, v)
			m.kick()
		}
		m.logf("маршруты: изменён базовый %s → %s", v, nv)
		return ListEntry{Kind: nk, Value: nv, Source: "base", Note: note, Applied: true}, "базовый список на роутере обновлён", nil
	}
	// своя запись
	if m.Store == nil || m.LoadErr {
		return ListEntry{}, "", errors.New("user-routes.json недоступен")
	}
	if hasOrigin(e, "user-routes") {
		if _, _, err := m.Store.Replace(k, v, nk, nv, note); err != nil {
			return ListEntry{}, "", err
		}
	} else {
		if st != nil {
			_ = m.R.Do(func(c *ros.Conn) error { return removeUserRouterOnly(c, st, v) })
		}
		if _, err := m.Store.Add(nk, nv, note); err != nil {
			return ListEntry{}, "", err
		}
	}
	m.kick()
	m.logf("маршруты: изменено %s → %s", v, nv)
	return ListEntry{Kind: nk, Value: nv, Source: "user", Note: note, Applied: m.R != nil}, "сохранено; mayak-user на роутере обновится через пару секунд", nil
}

// Delete убирает запись отовсюду.
func (m *Mikrotik) Delete(kind, value string) (string, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var st *rosState
	if m.R != nil {
		if st, err = m.readRouter(); err != nil {
			return "", fmt.Errorf("роутер недоступен по API: %w", err)
		}
	}
	e := findEntry(m.collect(st, ""), k, v)
	if e == nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, v)
	}
	if e.Source == "base" {
		if err := m.snapshotBaseLocked(st); err != nil {
			return "", err
		}
		if err := m.R.Do(func(c *ros.Conn) error { return removeBaseLocked(c, st, v) }); err != nil {
			return "", err
		}
	}
	if hasOrigin(e, "mayak-user") && st != nil {
		_ = m.R.Do(func(c *ros.Conn) error { return removeUserRouterOnly(c, st, v) })
	}
	if hasOrigin(e, "user-routes") && m.Store != nil && !m.LoadErr {
		if _, err := m.Store.Remove(k, v); err != nil {
			return "", err
		}
	}
	m.kick()
	m.logf("маршруты: удалено %s %s", k, v)
	return "удалено", nil
}

// ResetBase возвращает mayak-dst и базовые FWD к снимку.
func (m *Mikrotik) ResetBase() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.R == nil {
		return "", errors.New("API роутера не настроен")
	}
	b, err := os.ReadFile(m.snapshotPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "базовый список не менялся — сбрасывать нечего", nil
		}
		return "", err
	}
	var snap baseSnap
	if err := json.Unmarshal(b, &snap); err != nil {
		return "", fmt.Errorf("%s: %w", m.snapshotPath(), err)
	}
	st, err := m.readRouter()
	if err != nil {
		return "", fmt.Errorf("роутер недоступен по API: %w", err)
	}
	err = m.R.Do(func(c *ros.Conn) error {
		for _, d := range st.dns {
			if ros.IsBaseDNS(d) {
				if err := c.RemoveBaseFWD(d.ID); err != nil {
					return err
				}
			}
		}
		for _, e := range st.dst {
			if !e.Dynamic {
				if err := c.RemoveBaseAddress(e.ID); err != nil {
					return err
				}
			}
		}
		for _, a := range snap.List {
			cm := a.Comment
			if !strings.HasPrefix(cm, ros.BaseCommentPrefix) {
				cm = strings.TrimSpace(ros.BaseCommentPrefix + " " + cm)
			}
			if err := c.AddBaseAddress(normAddr(a.Address), cm); err != nil && !strings.Contains(err.Error(), "already have") {
				return err
			}
		}
		for _, d := range snap.DNS {
			cm := d.Comment
			if !strings.HasPrefix(cm, ros.BaseCommentPrefix) {
				cm = strings.TrimSpace(ros.BaseCommentPrefix + " " + cm)
			}
			if err := c.AddBaseFWD(d.Name, d.Forward, d.List, cm, d.MatchSub); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	m.logf("маршруты: базовый список mayak-dst восстановлен из снимка")
	return "базовый список восстановлен", nil
}
