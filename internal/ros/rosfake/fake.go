// Package rosfake — поддельный RouterOS API для тестов (вход, print/add/remove по таблицам).
package rosfake

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"

	"mayak/internal/ros"
)

// Server — таблицы по пути меню ("/ip/firewall/address-list" → записи).
type Server struct {
	User, Pass string

	mu     sync.Mutex
	Tables map[string][]map[string]string
	Log    []string // все принятые команды
	next   int
	ln     net.Listener
}

// Start запускает сервер на 127.0.0.1:случайный.
func Start(user, pass string) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{User: user, Pass: pass, Tables: map[string][]map[string]string{}, ln: ln, next: 100}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s, nil
}

// Addr — адрес для ros.Dial.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close останавливает сервер.
func (s *Server) Close() { _ = s.ln.Close() }

// Put добавляет запись в таблицу (с .id).
func (s *Server) Put(table string, kv map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	id := fmt.Sprintf("*%X", s.next)
	cp := map[string]string{".id": id}
	for k, v := range kv {
		cp[k] = v
	}
	s.Tables[table] = append(s.Tables[table], cp)
	return id
}

// Delete удаляет запись по .id (как если бы её убрали руками на роутере).
func (s *Server) Delete(table, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := s.Tables[table][:0]
	for _, r := range s.Tables[table] {
		if r[".id"] != id {
			rows = append(rows, r)
		}
	}
	s.Tables[table] = rows
}

// Rows — копия таблицы.
func (s *Server) Rows(table string) []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]string
	for _, r := range s.Tables[table] {
		cp := map[string]string{}
		for k, v := range r {
			cp[k] = v
		}
		out = append(out, cp)
	}
	return out
}

// Commands — журнал команд.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Log...)
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	authed := false
	send := func(words ...string) { _, _ = c.Write(ros.EncodeSentence(words...)) }
	for {
		ws, err := ros.ReadSentence(r)
		if err != nil {
			return
		}
		if len(ws) == 0 {
			continue
		}
		cmd := ws[0]
		attrs := map[string]string{}
		var query []string
		for _, w := range ws[1:] {
			switch {
			case strings.HasPrefix(w, "="):
				if i := strings.IndexByte(w[1:], '='); i >= 0 {
					attrs[w[1:i+1]] = w[i+2:]
				}
			case strings.HasPrefix(w, "?"):
				query = append(query, w[1:])
			}
		}
		s.mu.Lock()
		s.Log = append(s.Log, cmd)
		s.mu.Unlock()
		if cmd == "/login" {
			if attrs["name"] == s.User && attrs["password"] == s.Pass {
				authed = true
				send("!done")
			} else {
				send("!trap", "=message=invalid user name or password (6)")
				send("!done")
			}
			continue
		}
		if !authed {
			send("!fatal", "not logged in")
			return
		}
		i := strings.LastIndexByte(cmd, '/')
		table, verb := cmd[:i], cmd[i+1:]
		switch verb {
		case "print":
			s.mu.Lock()
			for _, row := range s.Tables[table] {
				ok := true
				for _, q := range query {
					if j := strings.IndexByte(q, '='); j >= 0 && row[q[:j]] != q[j+1:] {
						ok = false
					}
				}
				if !ok {
					continue
				}
				words := []string{"!re"}
				for k, v := range row {
					words = append(words, "="+k+"="+v)
				}
				send(words...)
			}
			s.mu.Unlock()
			send("!done")
		case "add":
			dup := false
			s.mu.Lock()
			if table == "/ip/firewall/address-list" {
				for _, row := range s.Tables[table] {
					if row["list"] == attrs["list"] && row["address"] == attrs["address"] {
						dup = true
					}
				}
			}
			s.mu.Unlock()
			if dup {
				send("!trap", "=message=failure: already have such entry")
				send("!done")
				continue
			}
			delete(attrs, ".id")
			id := s.Put(table, attrs)
			send("!done", "=ret="+id)
		case "remove":
			s.mu.Lock()
			rows := s.Tables[table]
			found := false
			for j, row := range rows {
				if row[".id"] == attrs[".id"] {
					s.Tables[table] = append(rows[:j:j], rows[j+1:]...)
					found = true
					break
				}
			}
			s.mu.Unlock()
			if !found {
				send("!trap", "=message=no such item")
			}
			send("!done")
		default:
			send("!trap", "=message=no such command")
			send("!done")
		}
	}
}
