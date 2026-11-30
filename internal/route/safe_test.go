package route

import (
	"net"
	"testing"
	"time"

	"mayak/internal/desync"
)

func TestSafeHostsDropRiskyStrategies(t *testing.T) {
	sts, err := desync.ParseList(DefaultStrategies)
	if err != nil {
		t.Fatal(err)
	}
	r := New(Config{Mode: ModeDirect, Strategies: sts})
	for _, h := range []string{"www.google.com", "google.com", "rr3---sn-abc.googlevideo.com", "fonts.gstatic.com"} {
		got := r.stratsFor(sts, h)
		for _, st := range got {
			if riskyMethod(st.Method) {
				t.Fatalf("%s: рискованный приём %s остался", h, st)
			}
		}
		if len(got) == 0 {
			t.Fatalf("%s: пустой список приёмов", h)
		}
	}
	if got := r.stratsFor(sts, "example.org"); len(got) != len(sts) {
		t.Fatalf("example.org: список приёмов урезан: %v", got)
	}
	only, _ := desync.ParseList("fake,oob")
	if got := r.stratsFor(only, "www.google.com"); len(got) != 1 || got[0].Method != "split" {
		t.Fatalf("только рискованные → ожидали tlsrec+split, получили %v", got)
	}
}

func TestBrokenHandshakeHeuristic(t *testing.T) {
	cases := []struct {
		c    clientClose
		want bool
	}{
		{clientClose{FirstByte: 0x15, Bytes: 7}, true},                                                               // открытый alert
		{clientClose{FirstByte: 0x14, Bytes: 30, ClosedBy: true, After: 300 * time.Millisecond, Down: 5000}, true},   // CCS + зашифрованный alert и сразу закрыл
		{clientClose{FirstByte: 0x14, Bytes: 64, ClosedBy: true, After: 15 * time.Second, Down: 5000}, false},        // preconnect: Finished и закрыл через 15 с
		{clientClose{FirstByte: 0x14, Bytes: 900, ClosedBy: true, After: 500 * time.Millisecond, Down: 5000}, false}, // был запрос
		{clientClose{FirstByte: 0x14, Bytes: 30, ClosedBy: false, After: 0, Down: 5000}, false},                      // закрыл сервер
		{clientClose{FirstByte: 0x17, Bytes: 40, ClosedBy: true, After: time.Second, Down: 200 << 10}, false},        // скачал много
		{clientClose{FirstByte: -1, Bytes: 0, ClosedBy: true, After: 100 * time.Millisecond}, false},                 // ничего не прислал
	}
	for i, tc := range cases {
		if got := brokenHandshake(tc.c); got != tc.want {
			t.Errorf("случай %d: %+v → %v, ждали %v", i, tc.c, got, tc.want)
		}
	}
}

func TestNoteBrokenTripsToTunnel(t *testing.T) {
	sts, _ := desync.ParseList(DefaultStrategies)
	r := New(Config{Mode: ModeAuto, Strategies: sts, Tunnel: func(c net.Conn, _ string) { _ = c.Close() }})
	soft := clientClose{FirstByte: 0x14, Bytes: 30, ClosedBy: true, After: 100 * time.Millisecond}
	r.noteBroken("example.org", "oob", soft)
	r.mu.Lock()
	if time.Now().Before(r.cache["example.org"].tunnel) {
		t.Fatal("одного мягкого признака мало, а сайт уже в туннеле")
	}
	r.mu.Unlock()
	r.noteBroken("example.org", "oob", soft)
	r.mu.Lock()
	e := r.cache["example.org"]
	if !time.Now().Before(e.tunnel) || !e.okUntil.IsZero() {
		t.Fatalf("после двух признаков ждали туннель и сброс «работает напрямую»: %+v", e)
	}
	r.mu.Unlock()
	r.noteBroken("other.org", "fake", clientClose{FirstByte: 0x15, Bytes: 7})
	r.mu.Lock()
	defer r.mu.Unlock()
	if !time.Now().Before(r.cache["other.org"].tunnel) {
		t.Fatal("открытый alert должен сразу отправить сайт в туннель")
	}
	if r.nBroken.Load() != 2 {
		t.Fatalf("счётчик порченых рукопожатий %d, ждали 2", r.nBroken.Load())
	}
}
