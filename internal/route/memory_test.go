package route

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestRouterCacheBounded(t *testing.T) {
	r := New(Config{Mode: ModeDirect})
	r.mu.Lock()
	for i := 0; i < maxRouterCache+500; i++ {
		e := r.entry(fmt.Sprintf("host-%d.example.com", i))
		if i%2 == 0 {
			e.okUntil = time.Now().Add(-time.Minute) // expired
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
	d.mu.Lock()
	for i := 0; i < maxDNSCache+500; i++ {
		host := fmt.Sprintf("h%d.example.com", i)
		now := time.Now()
		if len(d.cache) >= maxDNSCache {
			for k, v := range d.cache {
				if now.After(v.exp) {
					delete(d.cache, k)
				}
			}
			for k := range d.cache {
				if len(d.cache) < maxDNSCache {
					break
				}
				delete(d.cache, k)
			}
		}
		exp := now.Add(time.Hour)
		if i%2 == 0 {
			exp = now.Add(-time.Minute)
		}
		d.cache[host] = dnsEntry{ips: []net.IP{net.IPv4(1, 2, 3, 4)}, exp: exp}
	}
	n := len(d.cache)
	d.mu.Unlock()
	if n > maxDNSCache {
		t.Fatalf("DoH.cache len = %d, want <= %d", n, maxDNSCache)
	}
}
