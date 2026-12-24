// Package traffic — вкладка «Трафик»: живая лента соединений (через МАЯК, напрямую
// с обходом, мимо), ручные добавления «Мои добавления» и их синхронизация с роутером.
package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mayak/internal/ros"
)

// Route — одно ручное добавление.
type Route struct {
	Kind  string `json:"kind"`  // domain (с поддоменами) | ip (адрес или подсеть)
	Value string `json:"value"` // example.com | 1.2.3.4 | 1.2.3.0/24
	Added int64  `json:"added"`
	Note  string `json:"note,omitempty"` // откуда добавлено (устройство, адрес)
}

type fileFmt struct {
	Routes []Route `json:"routes"`
}

// Store — источник правды: /data/user-routes.json.
type Store struct {
	mu     sync.Mutex
	path   string
	routes []Route
	onSet  []func([]Route)
}

// Normalize приводит ввод к виду для списка: «https://www.Example.com/путь» → example.com,
// «*.example.com» → example.com, «1.2.3.4:443» → 1.2.3.4.
func Normalize(kind, v string) (string, string, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if _, _, err := net.ParseCIDR(v); err != nil {
		if i := strings.IndexAny(v, "/?#"); i >= 0 {
			v = v[:i]
		}
	}
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimSuffix(v, ".")
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	if kind == "" {
		if ros.ValidAddress(v) {
			kind = "ip"
		} else {
			kind = "domain"
		}
	}
	switch kind {
	case "ip":
		if strings.Contains(v, "/") {
			if _, n, err := net.ParseCIDR(v); err == nil {
				v = n.String()
			}
		}
		if !ros.ValidAddress(v) {
			return "", "", fmt.Errorf("%q — не внешний IP-адрес или подсеть", v)
		}
	case "domain":
		v = strings.TrimPrefix(v, "www.")
		if !ros.ValidDomain(v) {
			return "", "", fmt.Errorf("%q — не похоже на домен", v)
		}
	default:
		return "", "", errors.New("kind: domain или ip")
	}
	return kind, v, nil
}

// OpenStore читает файл (нет файла — пустой список).
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return s, err
	}
	var f fileFmt
	if err := json.Unmarshal(b, &f); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	for _, r := range f.Routes {
		if k, v, err := Normalize(r.Kind, r.Value); err == nil {
			r.Kind, r.Value = k, v
			s.routes = append(s.routes, r)
		}
	}
	return s, nil
}

// List — копия списка (новые сверху).
func (s *Store) List() []Route {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Route(nil), s.routes...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Added > out[j].Added })
	return out
}

// OnChange — вызывается после каждого изменения (и сразу с текущим списком).
func (s *Store) OnChange(f func([]Route)) {
	s.mu.Lock()
	s.onSet = append(s.onSet, f)
	cur := append([]Route(nil), s.routes...)
	s.mu.Unlock()
	f(cur)
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, _ := json.MarshalIndent(fileFmt{Routes: s.routes}, "", " ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) changed() {
	s.mu.Lock()
	cur := append([]Route(nil), s.routes...)
	fs := append([]func([]Route){}, s.onSet...)
	s.mu.Unlock()
	for _, f := range fs {
		f(cur)
	}
}

// Add добавляет (повтор — не ошибка). Возвращает нормализованную запись.
func (s *Store) Add(kind, value, note string) (Route, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return Route{}, err
	}
	s.mu.Lock()
	for _, r := range s.routes {
		if r.Kind == k && r.Value == v {
			s.mu.Unlock()
			return r, nil
		}
	}
	if len(s.routes) >= 500 {
		s.mu.Unlock()
		return Route{}, errors.New("уже 500 добавлений — сначала уберите лишние")
	}
	r := Route{Kind: k, Value: v, Added: time.Now().Unix(), Note: note}
	s.routes = append(s.routes, r)
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return r, fmt.Errorf("не удалось сохранить %s: %w", s.path, err)
	}
	s.changed()
	return r, nil
}

// Remove убирает запись; найдено ли.
func (s *Store) Remove(kind, value string) (bool, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	found := false
	out := s.routes[:0]
	for _, r := range s.routes {
		if r.Kind == k && r.Value == v {
			found = true
			continue
		}
		out = append(out, r)
	}
	s.routes = out
	if found {
		err = s.saveLocked()
	}
	s.mu.Unlock()
	if found {
		s.changed()
	}
	return found, err
}

// TunnelHosts — список для маршрутизатора МАЯКа (домены — с поддоменами).
func TunnelHosts(rs []Route) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Value)
	}
	return out
}

// Path — путь к файлу хранилища.
func (s *Store) Path() string { return s.path }

// Replace заменяет запись oldKind/oldValue на newKind/newValue с комментарием note.
// Если запись с новым значением уже есть (другая) — ошибка. Возвращает новую запись и признак, что старая нашлась.
func (s *Store) Replace(oldKind, oldValue, newKind, newValue, note string) (Route, bool, error) {
	ok, ov, err := Normalize(oldKind, oldValue)
	if err != nil {
		return Route{}, false, err
	}
	nk, nv, err := Normalize(newKind, newValue)
	if err != nil {
		return Route{}, false, err
	}
	s.mu.Lock()
	idx := -1
	for i, r := range s.routes {
		if r.Kind == ok && r.Value == ov {
			idx = i
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return Route{}, false, nil
	}
	for i, r := range s.routes {
		if i != idx && r.Kind == nk && r.Value == nv {
			s.mu.Unlock()
			return Route{}, true, fmt.Errorf("%s уже есть в списке", nv)
		}
	}
	nr := s.routes[idx]
	nr.Kind, nr.Value, nr.Note = nk, nv, note
	s.routes[idx] = nr
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return nr, true, fmt.Errorf("не удалось сохранить %s: %w", s.path, err)
	}
	s.changed()
	return nr, true, nil
}

// SetNote меняет комментарий записи (найдена ли).
func (s *Store) SetNote(kind, value, note string) (bool, error) {
	k, v, err := Normalize(kind, value)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	found := false
	for i, r := range s.routes {
		if r.Kind == k && r.Value == v {
			s.routes[i].Note = note
			found = true
		}
	}
	if found {
		err = s.saveLocked()
	}
	s.mu.Unlock()
	return found, err
}
