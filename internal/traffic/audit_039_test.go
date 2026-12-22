package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

// H-09: OpenStore различает отсутствие файла (nil err) и битый JSON (non-nil err).
func TestOpenStoreCorruptVsMissing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	s, err := OpenStore(missing)
	if err != nil {
		t.Fatalf("missing file returned err: %v", err)
	}
	if len(s.List()) != 0 {
		t.Fatalf("missing file expected empty list")
	}

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(corrupt); err == nil {
		t.Fatalf("corrupt JSON must return error so router sync is not wiped")
	}
}

// M-08: предкомпилированный isMineCompiled корректно матчит домены, поддомены и IP/CIDR.
func TestIsMineCompiled(t *testing.T) {
	domains := []string{"example.com"}
	var ips ipSet
	ips.add("203.0.113.5")
	ips.add("198.51.100.0/24")

	if !isMineCompiled(domains, &ips, "sub.Example.COM", "") {
		t.Fatalf("expected subdomain match")
	}
	if !isMineCompiled(domains, &ips, "", "198.51.100.42") {
		t.Fatalf("expected CIDR match")
	}
	if isMineCompiled(domains, &ips, "other.com", "192.0.2.1") {
		t.Fatalf("unexpected match")
	}
}
