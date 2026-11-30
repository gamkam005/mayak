package route

import (
	"net"
	"testing"
	"time"
)

func TestUserTunnelOnTheFly(t *testing.T) {
	var got []string
	r := New(Config{Mode: ModeAuto, Tunnel: func(c net.Conn, target string) { got = append(got, target); _ = c.Close() }})
	if hit, _ := r.InTunnelList("rr1.googlevideo.com"); hit {
		t.Fatal("до добавления уже в туннеле")
	}
	r.SetUserTunnel([]string{"googlevideo.com", "149.154.160.0/20"})
	if hit, why := r.InTunnelList("rr1.googlevideo.com"); !hit || why != "мои добавления" {
		t.Fatalf("поддомен: %v %q", hit, why)
	}
	a, b := net.Pipe()
	go func() { _, _ = b.Read(make([]byte, 1)) }()
	r.Handle(a, "149.154.167.50:443")
	if len(got) != 1 {
		t.Fatalf("IP из «Моих добавлений» не ушёл в туннель: %v", got)
	}
	fl := r.Flows()
	if len(fl) != 1 || fl[0].Path != "tunnel" || fl[0].Why != "мои добавления" || fl[0].Open {
		t.Fatalf("лента: %+v", fl)
	}
	r.SetUserTunnel(nil)
	if hit, _ := r.InTunnelList("rr1.googlevideo.com"); hit {
		t.Fatal("после удаления всё ещё в туннеле")
	}
	_ = time.Second
}
