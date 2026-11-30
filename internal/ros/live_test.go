package ros

import (
	"context"
	"os"
	"testing"
)

// Проверка на живом RouterOS (CHR): ROS_ADDR=127.0.0.1:18728 ROS_USER=… ROS_PASS_FILE=… go test -run Live -v
func TestLiveRead(t *testing.T) {
	addr := os.Getenv("ROS_ADDR")
	if addr == "" {
		t.Skip("ROS_ADDR не задан")
	}
	pb, err := os.ReadFile(os.Getenv("ROS_PASS_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Dial(context.Background(), addr, os.Getenv("ROS_USER"), string(trimNL(pb)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, err := c.Identity()
	t.Logf("identity %q %v", id, err)
	cs, err := c.Connections()
	t.Logf("conns %d %v", len(cs), err)
	for i, k := range cs {
		if i < 5 {
			t.Logf("  %+v", k)
		}
	}
	dc, err := c.DNSCache()
	t.Logf("dns cache %d %v", len(dc), err)
	for i, k := range dc {
		if i < 5 {
			t.Logf("  %+v", k)
		}
	}
	ls, err := c.Leases()
	t.Logf("leases %d %v %+v", len(ls), err, ls)
	srv, doh, err := c.DNSServers()
	t.Logf("dns servers %v doh=%v %v", srv, doh, err)
	al, err := c.AddressList("mayak-dst")
	t.Logf("mayak-dst %d %v", len(al), err)
	ud, err := c.UserDNS()
	t.Logf("user dns %v %v", ud, err)
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
