package traffic

// Раздел «Настройки → Маршруты через МАЯК» на Asuswrt-Merlin.
//
// На Merlin через МАЯК идёт то, что перечислено в файлах:
//   sites.txt        — базовый список (домены; IP/подсети тоже допустимы);
//   user-sites.txt   — свои домены и IP/подсети (комментарии — строки «# …»);
//   user-routes.json — «Мои добавления» из вкладки «Трафик».
// dnsmasq и ipset наполняет mayak-merlin.sh по sites.txt и user-sites.txt, поэтому
// изменения здесь пишутся в эти файлы, а затем вызывается «mayak-merlin.sh apply».
// Перед первым изменением базового списка его копия сохраняется в sites.default.txt —
// к ней возвращает «Сбросить базовый список».

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ListEntry — одна запись списка маршрутов для панели.
type ListEntry struct {
	Kind    string   `json:"kind"` // domain | ip
	Value   string   `json:"value"`
	Source  string   `json:"source"`           // base | user
	Origin  string   `json:"origin,omitempty"` // sites | user-sites | user-routes | mayak-dst | mayak-user | dns
	Origins []string `json:"origins,omitempty"`
	Note    string   `json:"note,omitempty"`
	Applied bool     `json:"applied"` // запись реально применяется роутером
}

// ListResult — ответ GET /api/routes/list.
type ListResult struct {
	Platform  string         `json:"platform"` // merlin | mikrotik | local
	Entries   []ListEntry    `json:"entries"`
	Counts    map[string]int `json:"counts"`
	CanReset  bool           `json:"can_reset"`
	BaseSaved bool           `json:"base_saved"`
	Warning   string         `json:"warning,omitempty"`
}

var (
	ErrDuplicate = errors.New("такая запись уже есть")
	ErrNotFound  = errors.New("запись не найдена")
	reIPLine     = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$`)
)

func kindOf(v string) string {
	if reIPLine.MatchString(v) || strings.Contains(v, "/") || strings.Count(v, ":") >= 2 {
		return "ip"
	}
	return "domain"
}

// CleanNote — комментарий без управляющих символов, не длиннее 80.
func CleanNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if rs := []rune(s); len(rs) > 80 {
		s = string(rs[:80])
	}
	return s
}

// ---------- файл-список (sites.txt / user-sites.txt) ----------

type listFile struct {
	lines []string
	mode  os.FileMode
}

type parsedLine struct {
	value, inline string
	groupNote     string // ближайший комментарий-заголовок над записью
	isEntry       bool
}

func readListFile(path string) (*listFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &listFile{mode: 0o644}, nil
		}
		return nil, err
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	var lines []string
	if s != "" {
		lines = strings.Split(s, "\n")
	}
	return &listFile{lines: lines, mode: mode}, nil
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (f *listFile) save(path string) error {
	var sb strings.Builder
	for _, l := range f.lines {
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(sb.String()), f.mode)
}

func splitInline(s string) (string, string) {
	if i := strings.IndexByte(s, '#'); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
	}
	return strings.TrimSpace(s), ""
}

// genericHeader — служебные строки-комментарии, которые не считаются комментарием записи.
func genericHeader(c string) bool {
	l := strings.ToLower(c)
	return strings.HasPrefix(l, "свои сайты") || strings.HasPrefix(l, "базов")
}

func (f *listFile) parse() []parsedLine {
	out := make([]parsedLine, len(f.lines))
	group := ""
	prevComment := false
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		switch {
		case t == "":
			group = ""
			prevComment = false
			continue
		case strings.HasPrefix(t, "#"):
			c := strings.TrimSpace(strings.TrimPrefix(t, "#"))
			if prevComment && group != "" {
				group += " " + c
			} else {
				group = c
			}
			prevComment = true
			if genericHeader(c) {
				group = ""
			}
			continue
		}
		v, inl := splitInline(t)
		if fs := strings.Fields(v); len(fs) > 0 {
			v = fs[0]
		}
		out[i] = parsedLine{value: strings.ToLower(strings.TrimSuffix(v, ".")), inline: inl, groupNote: group, isEntry: v != ""}
		prevComment = false
	}
	return out
}

type fileEntry struct {
	value, note string
}

func (f *listFile) entries() []fileEntry {
	var out []fileEntry
	for _, p := range f.parse() {
		if !p.isEntry {
			continue
		}
		n := p.inline
		if n == "" {
			n = p.groupNote
		}
		out = append(out, fileEntry{value: p.value, note: n})
	}
	return out
}

func (f *listFile) find(value string) int {
	for i, p := range f.parse() {
		if p.isEntry && p.value == value {
			return i
		}
	}
	return -1
}

func fmtLine(value, note string) string {
	if note = CleanNote(note); note != "" {
		return value + " # " + note
	}
	return value
}

func (f *listFile) remove(value string) bool {
	found := false
	var out []string
	ps := f.parse()
	for i, l := range f.lines {
		if ps[i].isEntry && ps[i].value == value {
			found = true
			continue
		}
		out = append(out, l)
	}
	f.lines = out
	return found
}

// replace меняет запись на месте. keepNote — оставить прежний комментарий в строке.
func (f *listFile) replace(old, value, note string, keepNote bool) bool {
	i := f.find(old)
	if i < 0 {
		return false
	}
	if keepNote {
		_, note = splitInline(strings.TrimSpace(f.lines[i]))
	}
	f.lines[i] = fmtLine(value, note)
	return true
}

func (f *listFile) append(value, note string) {
	if n := len(f.lines); n > 0 && strings.TrimSpace(f.lines[n-1]) == "" {
		f.lines = f.lines[:n-1]
	}
	f.lines = append(f.lines, fmtLine(value, note))
}

// ---------- менеджер Merlin ----------

// Merlin — списки маршрутов на Asuswrt-Merlin.
type Merlin struct {
	mu      sync.Mutex
	own     atomic.Int32 // >0, пока сам Merlin меняет Store под m.mu (защита от повторного входа в SyncMirror)
	Dir     string
	Store   *Store
	Apply   func() (string, error) // применить к dnsmasq/ipset; nil — не применять
	Logf    func(string, ...any)
	LoadErr bool // user-routes.json не прочитан
}

func (m *Merlin) sites() string  { return filepath.Join(m.Dir, "sites.txt") }
func (m *Merlin) deflt() string  { return filepath.Join(m.Dir, "sites.default.txt") }
func (m *Merlin) user() string   { return filepath.Join(m.Dir, "user-sites.txt") }
func (m *Merlin) mirror() string { return filepath.Join(m.Dir, "user-routes.mirror.json") }
func (m *Merlin) logf(f string, a ...any) {
	if m.Logf != nil {
		m.Logf(f, a...)
	}
}

// lockOwn берёт m.mu и помечает, что изменения Store сейчас делает сам Merlin:
// его методы сами обновляют зеркало (writeMirrorLocked), поэтому OnChange-колбэк
// в это время не должен синхронно вызывать SyncMirror (иначе повторный захват m.mu — deadlock).
func (m *Merlin) lockOwn() {
	m.own.Add(1)
	m.mu.Lock()
}

func (m *Merlin) unlockOwn() {
	m.mu.Unlock()
	m.own.Add(-1)
}

// OnStoreChange — обработчик Store.OnChange: отражает изменения «Моих добавлений»
// из вкладки «Трафик» в user-sites.txt. Изменения, сделанные самим Merlin (Add/Edit/Delete),
// пропускаются — он обновляет зеркало сам.
func (m *Merlin) OnStoreChange([]Route) {
	if m.own.Load() > 0 {
		return
	}
	m.SyncMirror()
}

// IsMerlinDir — в папке лежат списки Merlin.
func IsMerlinDir(dir string) bool {
	return fileExists(filepath.Join(dir, "sites.txt")) || fileExists(filepath.Join(dir, "mayak-merlin.sh"))
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func sameOrSub(a, b string) bool { return a == b || strings.HasSuffix(a, "."+b) }

type merlinState struct {
	base, usr *listFile
	routes    []Route
}

func (m *Merlin) load() (*merlinState, error) {
	b, err := readListFile(m.sites())
	if err != nil {
		return nil, err
	}
	u, err := readListFile(m.user())
	if err != nil {
		return nil, err
	}
	st := &merlinState{base: b, usr: u}
	if m.Store != nil && !m.LoadErr {
		st.routes = m.Store.List()
	}
	return st, nil
}

func baseNote(e fileEntry) string {
	if e.note != "" {
		return e.note
	}
	return "базовый список"
}

// List — все записи, идущие через МАЯК.
func (m *Merlin) List() (ListResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncMirrorLocked()
	return m.listLocked()
}

func (m *Merlin) listLocked() (ListResult, error) {
	res := ListResult{Platform: "merlin", CanReset: true}
	st, err := m.load()
	if err != nil {
		return res, err
	}
	idx := map[string]int{}
	add := func(e ListEntry) {
		k := e.Kind + "|" + e.Value
		if i, ok := idx[k]; ok {
			cur := &res.Entries[i]
			cur.Origins = append(cur.Origins, e.Origin)
			if cur.Source != "base" && e.Source == "base" {
				cur.Source = "base"
			}
			if e.Note != "" && e.Note != "базовый список" && (cur.Note == "" || cur.Note == "базовый список" || e.Origin == "user-routes") {
				cur.Note = e.Note
			}
			cur.Applied = cur.Applied || e.Applied
			return
		}
		e.Origins = []string{e.Origin}
		idx[k] = len(res.Entries)
		res.Entries = append(res.Entries, e)
	}
	for _, e := range st.base.entries() {
		add(ListEntry{Kind: kindOf(e.value), Value: e.value, Source: "base", Origin: "sites", Note: baseNote(e), Applied: true})
	}
	userVals := map[string]bool{}
	for _, e := range st.usr.entries() {
		userVals[e.value] = true
		add(ListEntry{Kind: kindOf(e.value), Value: e.value, Source: "user", Origin: "user-sites", Note: e.note, Applied: true})
	}
	for _, r := range st.routes {
		applied := userVals[r.Value]
		if !applied && r.Kind == "domain" { // поддомен домена из user-sites тоже применяется
			for v := range userVals {
				if kindOf(v) == "domain" && sameOrSub(r.Value, v) {
					applied = true
				}
			}
		}
		add(ListEntry{Kind: r.Kind, Value: r.Value, Source: "user", Origin: "user-routes", Note: r.Note, Applied: applied})
	}
	sortEntries(res.Entries)
	res.Entries = nonNil(res.Entries)
	res.Counts = countEntries(res.Entries)
	res.BaseSaved = fileExists(m.deflt())
	if m.LoadErr {
		res.Warning = "не удалось прочитать user-routes.json — «Мои добавления» не показаны"
	}
	return res, nil
}

func nonNil(e []ListEntry) []ListEntry {
	if e == nil {
		return []ListEntry{}
	}
	return e
}

func sortEntries(es []ListEntry) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Source != b.Source {
			return a.Source == "user"
		}
		if a.Kind != b.Kind {
			return a.Kind == "domain"
		}
		return a.Value < b.Value
	})
}

func countEntries(es []ListEntry) map[string]int {
	c := map[string]int{"all": len(es)}
	for _, e := range es {
		c[e.Source]++
		if e.Kind == "domain" {
			c["domains"]++
		} else {
			c["ips"]++
		}
	}
	return c
}

func (st *merlinState) where(kind, value string) (inBase, inUser bool, route *Route) {
	for _, e := range st.base.entries() {
		if e.value == value && kindOf(e.value) == kind {
			inBase = true
		}
	}
	for _, e := range st.usr.entries() {
		if e.value == value && kindOf(e.value) == kind {
			inUser = true
		}
	}
	for i := range st.routes {
		if st.routes[i].Value == value && st.routes[i].Kind == kind {
			route = &st.routes[i]
		}
	}
	return
}

func (m *Merlin) snapshotBaseLocked() error {
	if fileExists(m.deflt()) {
		return nil
	}
	b, err := os.ReadFile(m.sites())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			b = nil
		} else {
			return err
		}
	}
	return writeFileAtomic(m.deflt(), b, 0o644)
}

func (m *Merlin) applyLocked() string {
	if m.Apply == nil {
		return ""
	}
	msg, err := m.Apply()
	if err != nil {
		m.logf("маршруты: применение не удалось: %v", err)
		return "сохранено, но применить не удалось: " + err.Error()
	}
	return msg
}

// Add — новая своя запись (в user-sites.txt и user-routes.json).
func (m *Merlin) Add(kind, value, note string) (ListEntry, string, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return ListEntry{}, "", err
	}
	note = CleanNote(note)
	m.lockOwn()
	defer m.unlockOwn()
	m.syncMirrorLocked()
	st, err := m.load()
	if err != nil {
		return ListEntry{}, "", err
	}
	b, u, r := st.where(k, v)
	if b || u || r != nil {
		return ListEntry{}, "", fmt.Errorf("%w: %s", ErrDuplicate, v)
	}
	st.usr.append(v, note)
	if err := st.usr.save(m.user()); err != nil {
		return ListEntry{}, "", err
	}
	if m.Store != nil && !m.LoadErr {
		if _, err := m.Store.Add(k, v, note); err != nil {
			return ListEntry{}, "", err
		}
	}
	m.writeMirrorLocked()
	m.logf("маршруты: добавлено %s %s", k, v)
	return ListEntry{Kind: k, Value: v, Source: "user", Note: note, Applied: true}, m.applyLocked(), nil
}

// Edit меняет запись (любую: базовую или свою).
func (m *Merlin) Edit(kind, value, newValue, note string) (ListEntry, string, error) {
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
	m.lockOwn()
	defer m.unlockOwn()
	m.syncMirrorLocked()
	st, err := m.load()
	if err != nil {
		return ListEntry{}, "", err
	}
	b, u, r := st.where(k, v)
	if !b && !u && r == nil {
		return ListEntry{}, "", fmt.Errorf("%w: %s", ErrNotFound, v)
	}
	if nk != k || nv != v {
		nb, nu, nr := st.where(nk, nv)
		if nb || nu || nr != nil {
			return ListEntry{}, "", fmt.Errorf("%w: %s", ErrDuplicate, nv)
		}
	}
	src := "user"
	if b {
		src = "base"
		if err := m.snapshotBaseLocked(); err != nil {
			return ListEntry{}, "", err
		}
		st.base.replace(v, nv, note, false)
		if err := st.base.save(m.sites()); err != nil {
			return ListEntry{}, "", err
		}
		// если та же запись была и в своих списках — там тоже меняем, чтобы старое не осталось
		if u {
			st.usr.replace(v, nv, "", true)
			_ = st.usr.save(m.user())
		}
	} else if u {
		st.usr.replace(v, nv, note, false)
		if err := st.usr.save(m.user()); err != nil {
			return ListEntry{}, "", err
		}
	} else { // было только в «Моих добавлениях» — переносим в user-sites.txt, чтобы применялось
		st.usr.append(nv, note)
		if err := st.usr.save(m.user()); err != nil {
			return ListEntry{}, "", err
		}
	}
	if m.Store != nil && !m.LoadErr {
		switch {
		case r != nil:
			if _, _, err := m.Store.Replace(k, v, nk, nv, note); err != nil {
				return ListEntry{}, "", err
			}
		case !b:
			if _, err := m.Store.Add(nk, nv, note); err != nil {
				return ListEntry{}, "", err
			}
		}
	}
	m.writeMirrorLocked()
	m.logf("маршруты: изменено %s → %s", v, nv)
	return ListEntry{Kind: nk, Value: nv, Source: src, Note: note, Applied: true}, m.applyLocked(), nil
}

// Delete убирает запись отовсюду (базовый список, user-sites.txt, user-routes.json).
func (m *Merlin) Delete(kind, value string) (string, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return "", err
	}
	m.lockOwn()
	defer m.unlockOwn()
	m.syncMirrorLocked()
	st, err := m.load()
	if err != nil {
		return "", err
	}
	b, u, r := st.where(k, v)
	if !b && !u && r == nil {
		return "", fmt.Errorf("%w: %s", ErrNotFound, v)
	}
	if b {
		if err := m.snapshotBaseLocked(); err != nil {
			return "", err
		}
		st.base.remove(v)
		if err := st.base.save(m.sites()); err != nil {
			return "", err
		}
	}
	if u {
		st.usr.remove(v)
		if err := st.usr.save(m.user()); err != nil {
			return "", err
		}
	}
	if r != nil && m.Store != nil {
		if _, err := m.Store.Remove(k, v); err != nil {
			return "", err
		}
	}
	m.writeMirrorLocked()
	m.logf("маршруты: удалено %s %s", k, v)
	return m.applyLocked(), nil
}

// ResetBase возвращает sites.txt к эталону sites.default.txt.
func (m *Merlin) ResetBase() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !fileExists(m.deflt()) {
		return "базовый список не менялся — сбрасывать нечего", nil
	}
	b, err := os.ReadFile(m.deflt())
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(m.sites(), b, 0o644); err != nil {
		return "", err
	}
	m.logf("маршруты: базовый список сброшен к sites.default.txt")
	msg := m.applyLocked()
	if msg == "" {
		msg = "базовый список восстановлен"
	}
	return msg, nil
}

// ---------- зеркало «Моих добавлений» в user-sites.txt ----------
//
// «Мои добавления» (вкладка «Трафик») на Merlin раньше хранились только в user-routes.json
// и на dnsmasq/ipset не влияли. Теперь они отражаются в user-sites.txt: что добавлено во
// вкладке — дописывается, что там убрано — убирается. Чтобы отличать «убрано во вкладке»
// от «никогда там не было», прошлое состояние запоминается в user-routes.mirror.json.

func readMirror(path string) (map[string]bool, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var l []string
	if json.Unmarshal(b, &l) != nil {
		return nil, false
	}
	m := map[string]bool{}
	for _, v := range l {
		m[v] = true
	}
	return m, true
}

func (m *Merlin) writeMirrorLocked() {
	if m.Store == nil || m.LoadErr {
		return
	}
	l := []string{}
	for _, r := range m.Store.List() {
		l = append(l, r.Kind+"|"+r.Value)
	}
	sort.Strings(l)
	b, _ := json.Marshal(l)
	_ = writeFileAtomic(m.mirror(), append(b, '\n'), 0o644)
}

// SyncMirror — отразить «Мои добавления» в user-sites.txt (после их изменения во вкладке «Трафик»).
func (m *Merlin) SyncMirror() {
	m.mu.Lock()
	changed := m.syncMirrorLocked()
	m.mu.Unlock()
	if changed {
		m.applyLocked()
	}
}

func (m *Merlin) syncMirrorLocked() bool {
	if m.Store == nil || m.LoadErr {
		return false
	}
	prev, had := readMirror(m.mirror())
	cur := map[string]Route{}
	for _, r := range m.Store.List() {
		cur[r.Kind+"|"+r.Value] = r
	}
	st, err := m.load()
	if err != nil {
		return false
	}
	inFiles := map[string]bool{}
	for _, e := range st.base.entries() {
		inFiles[e.value] = true
	}
	for _, e := range st.usr.entries() {
		inFiles[e.value] = true
	}
	changed := false
	for key, r := range cur {
		if !inFiles[r.Value] && (!had || !prev[key]) {
			st.usr.append(r.Value, r.Note)
			inFiles[r.Value] = true
			changed = true
		}
	}
	if had {
		for key := range prev {
			if _, ok := cur[key]; ok {
				continue
			}
			_, v, _ := strings.Cut(key, "|")
			if st.usr.remove(v) {
				changed = true
			}
		}
	}
	if changed {
		if err := st.usr.save(m.user()); err != nil {
			m.logf("маршруты: не удалось записать user-sites.txt: %v", err)
			return false
		}
	}
	m.writeMirrorLocked()
	return changed
}

func runCmd(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// ScriptApply — применение через mayak-merlin.sh apply (с ограничением по времени).
func ScriptApply(dir string) func() (string, error) {
	return func() (string, error) {
		sh := filepath.Join(dir, "mayak-merlin.sh")
		if !fileExists(sh) {
			return "", errors.New("нет " + sh)
		}
		type res struct {
			out []byte
			err error
		}
		done := make(chan res, 1)
		go func() {
			out, err := runCmd(sh, "apply")
			done <- res{out, err}
		}()
		select {
		case r := <-done:
			if r.err != nil {
				return "", fmt.Errorf("mayak-merlin.sh apply: %v %s", r.err, strings.TrimSpace(string(r.out)))
			}
			return "применено к dnsmasq/ipset", nil
		case <-time.After(60 * time.Second):
			return "", errors.New("mayak-merlin.sh apply не завершился за 60 с")
		}
	}
}
