package main

// Раздел «Настройки → Маршруты через МАЯК»: полный список того, что идёт через МАЯК,
// с добавлением, изменением, удалением и сбросом базового списка.
//
//	GET  /api/routes/list                          — все записи (базовые и свои)
//	POST /api/routes/add    {value, note}          — добавить свою запись
//	POST /api/routes/edit   {kind, value, new_value, note}
//	POST /api/routes/delete {kind, value}
//	POST /api/routes/reset_base                    — вернуть базовый список к эталону

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"mayak/internal/traffic"
)

type routesBackend interface {
	List() (traffic.ListResult, error)
	Add(kind, value, note string) (traffic.ListEntry, string, error)
	Edit(kind, value, newValue, note string) (traffic.ListEntry, string, error)
	Delete(kind, value string) (string, error)
	ResetBase() (string, error)
}

func setupRoutes(env *trafficEnv, logf func(string, ...any)) map[string]http.HandlerFunc {
	if env == nil || env.store == nil {
		return nil
	}
	var be routesBackend
	if traffic.IsMerlinDir(env.dir) {
		m := &traffic.Merlin{Dir: env.dir, Store: env.store, Apply: traffic.ScriptApply(env.dir), Logf: logf, LoadErr: env.loadErr}
		be = m
		env.store.OnChange(m.OnStoreChange)
		logf("маршруты: режим Asuswrt-Merlin, списки в %s", env.dir)
	} else {
		be = &traffic.Mikrotik{R: env.rr, Store: env.store, Dir: env.dir, Kick: env.kick, Logf: logf, LoadErr: env.loadErr}
	}
	return routesHandlers(be)
}

type routesReq struct {
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	NewValue string `json:"new_value"`
	Note     string `json:"note"`
}

func routesHandlers(be routesBackend) map[string]http.HandlerFunc {
	reply := func(w http.ResponseWriter, msg string, entry *traffic.ListEntry) {
		res, err := be.List()
		out := map[string]any{"ok": true, "msg": msg, "list": res}
		if entry != nil {
			out["entry"] = entry
		}
		if err != nil {
			out["warning"] = err.Error()
		}
		writeJS(w, http.StatusOK, out)
	}
	fail := func(w http.ResponseWriter, err error) {
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, traffic.ErrDuplicate):
			code = http.StatusConflict
		case errors.Is(err, traffic.ErrNotFound):
			code = http.StatusNotFound
		}
		writeJS(w, code, map[string]any{"ok": false, "err": err.Error()})
	}
	decode := func(w http.ResponseWriter, r *http.Request) (routesReq, bool) {
		var in routesReq
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return in, false
		}
		if r.ContentLength != 0 {
			if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
				writeJS(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "неверный JSON"})
				return in, false
			}
		}
		return in, true
	}
	return map[string]http.HandlerFunc{
		"/api/routes/list": func(w http.ResponseWriter, r *http.Request) {
			res, err := be.List()
			if err != nil {
				writeJS(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
				return
			}
			writeJS(w, http.StatusOK, map[string]any{"ok": true, "list": res})
		},
		"/api/routes/add": func(w http.ResponseWriter, r *http.Request) {
			in, ok := decode(w, r)
			if !ok {
				return
			}
			e, msg, err := be.Add(in.Kind, in.Value, in.Note)
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, msg, &e)
		},
		"/api/routes/edit": func(w http.ResponseWriter, r *http.Request) {
			in, ok := decode(w, r)
			if !ok {
				return
			}
			e, msg, err := be.Edit(in.Kind, in.Value, in.NewValue, in.Note)
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, msg, &e)
		},
		"/api/routes/delete": func(w http.ResponseWriter, r *http.Request) {
			in, ok := decode(w, r)
			if !ok {
				return
			}
			msg, err := be.Delete(in.Kind, in.Value)
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, msg, nil)
		},
		"/api/routes/reset_base": func(w http.ResponseWriter, r *http.Request) {
			if _, ok := decode(w, r); !ok {
				return
			}
			msg, err := be.ResetBase()
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, msg, nil)
		},
	}
}
