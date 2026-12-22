package sub

import (
	"testing"
	"time"
)

func TestPoolRemapPrunesStaleResults(t *testing.T) {
	p := New(Options{})
	if p.opt.ProbeWorkers != 4 {
		t.Fatalf("default ProbeWorkers = %d, want 4", p.opt.ProbeWorkers)
	}
	old := map[string]*Node{
		"old1": {ID: "old1", Source: "s1", Proto: "vless", Host: "1.1.1.1", Port: 443},
		"old2": {ID: "old2", Source: "s1", Proto: "vless", Host: "2.2.2.2", Port: 443},
		"keep": {ID: "keep", Source: "s1", Proto: "vless", Host: "3.3.3.3", Port: 443},
	}
	p.nodes = map[string]*Node{
		"keep": old["keep"],
	}
	p.res["old1"] = &Result{ID: "old1", OK: true, Checked: time.Now()}
	p.res["old2"] = &Result{ID: "old2", OK: false, Checked: time.Now()}
	p.res["keep"] = &Result{ID: "keep", OK: true, Checked: time.Now()}
	p.verified["old1"] = time.Now()
	p.verified["keep"] = time.Now()

	p.remapLocked(old)

	if len(p.res) != 1 || p.res["keep"] == nil {
		t.Fatalf("p.res not pruned: %+v", p.res)
	}
	if len(p.verified) != 1 || p.verified["keep"].IsZero() {
		t.Fatalf("p.verified not pruned: %+v", p.verified)
	}
}
