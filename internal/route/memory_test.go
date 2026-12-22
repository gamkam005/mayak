package route

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestRouterCacheBounded(t *testing.T) {
	r := &Router{cache: map[string]*entry{}}
	r.mu.Lock()
	for i := 0; i < maxRouterCache+500; i++ {
		e := r.entry(fmt.Sprintf("host-%d.example.com", i))
		if i%2 == 0 {
			e.okUntil = time.Now().Add(-time.Minute) // просрочен
		} else {
			e.okUntil = time.Now().Add(time.Hour)
		}
	}
	n := len(r.cache)
	r.mu.Unlock()
	if n > maxRouterCache {
		t.Fatalf("Router.cache len = %d, want <= %d", n, maxRouterCache)
	}
}

func TestDoHCacheBounded(t *testing.T) {
	d := NewDoH(nil)
	now := time.Now()
	for i := 0; i < maxDNSCache+500; i++ {
		host := fmt.Sprintf("h%d.example.com", i)
		exp := now.Add(time.Hour)
		if i%2 == 0 {
			exp = now.Add(-time.Minute)
		}
		d.putCache(host, []net.IP{net.IPv4(1, 2, 3, 4)}, exp)
	}
	d.mu.Lock()
	n := len(d.cache)
	d.mu.Unlock()
	if n > maxDNSCache {
		t.Fatalf("DoH.cache len = %d, want <= %d", n, maxDNSCache)
	}
}
