package sub

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// C-01: конкурентные Recheck и Reload не должны паниковать (nil deref) и возвращать удалённые узлы.
func TestRecheckConcurrentReloadNoPanic(t *testing.T) {
	link1 := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?encryption=none&security=none#node-one"
	link2 := "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443?encryption=none&security=none#node-two"
	link3 := "vless://33333333-3333-3333-3333-333333333333@3.3.3.3:443?encryption=none&security=none#node-three"

	p := New(Options{
		Links:        link1 + "\n" + link2,
		ProbeWorkers: 4,
		ProbeTimeout: 50 * time.Millisecond,
	})
	p.probeFn = func(ctx context.Context, n *Node, _ string, _ time.Duration) (time.Duration, error) {
		time.Sleep(5 * time.Millisecond)
		return 10 * time.Millisecond, nil
	}
	p.rebuild(context.Background(), false)
	p.mu.Lock()
	for id := range p.nodes {
		p.alive = append(p.alive, id)
		p.pinned[id] = true
		p.res[id] = &Result{ID: id, OK: true, Delay: 10, Checked: time.Now()}
	}
	p.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			p.Recheck(context.Background())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if i%2 == 0 {
				p.Reload(nil, link3)
			} else {
				p.Reload(nil, link1+"\n"+link2)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	wg.Wait()
}

// H-01: ParseText и addHistLocked клонируют строки, чтобы подстроки не удерживали многомегабайтный body.
func TestParseTextClonesSubstrings(t *testing.T) {
	link := "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption=none&security=none#MyServerName"
	body := strings.Repeat("# comment padding line\n", 10000) + link + "\n" + strings.Repeat("# tail\n", 10000)

	bodyStart := uintptr(unsafe.Pointer(unsafe.StringData(body)))
	bodyEnd := bodyStart + uintptr(len(body))
	insideBody := func(s string) bool {
		if len(s) == 0 {
			return false
		}
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		return ptr >= bodyStart && ptr < bodyEnd
	}

	nodes, bad := ParseText(body)
	if bad != 0 || len(nodes) != 1 {
		t.Fatalf("ParseText got %d nodes, %d bad", len(nodes), bad)
	}
	n := nodes[0]
	for name, val := range map[string]string{"Link": n.Link, "Host": n.Host, "Name": n.Name} {
		if insideBody(val) {
			t.Fatalf("Node.%s still aliases big subscription body", name)
		}
	}

	p := New(Options{})
	subName := body[strings.Index(body, "MyServerName") : strings.Index(body, "MyServerName")+len("MyServerName")]
	p.mu.Lock()
	p.addHistLocked(HistEntry{Node: n.ID, Name: subName, IP: "198.51.100.10"})
	gotName := p.hist[len(p.hist)-1].Name
	p.mu.Unlock()
	if insideBody(gotName) {
		t.Fatalf("HistEntry.Name still aliases big subscription body")
	}
}

// H-03: dlTest передаёт в dial внешний контекст с таймаутом, а не WithoutCancel из http.Transport.
func TestDLTestDialReceivesTimeoutCtx(t *testing.T) {
	dialCanceled := make(chan bool, 1)
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case <-ctx.Done():
			dialCanceled <- true
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
			dialCanceled <- false
			return nil, errors.New("timeout ctx was not propagated")
		}
	}
	start := time.Now()
	_ = dlTest(context.Background(), dial, "http://198.51.100.1/test", 1024, 150*time.Millisecond, 150*time.Millisecond, 250*time.Millisecond)
	elapsed := time.Since(start)
	select {
	case ok := <-dialCanceled:
		if !ok {
			t.Fatalf("dial ctx was not canceled on dlTest timeout")
		}
	case <-time.After(time.Second):
		t.Fatalf("dial never observed context cancellation")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("dlTest took too long: %v", elapsed)
	}
}

// H-08: writeFileAtomic атомарно пишет файл и не затирает существующий при ошибке записи.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := writeFileAtomic(path, []byte("good-v1")); err != nil {
		t.Fatalf("initial writeFileAtomic: %v", err)
	}
	if err := writeFileAtomic(path, []byte("good-v2")); err != nil {
		t.Fatalf("second writeFileAtomic: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "good-v2" {
		t.Fatalf("got %q, %v; want good-v2", string(b), err)
	}
	// Попытка записи в несуществующий/невалидный путь (файл вместо каталога) должна вернуть ошибку.
	badPath := filepath.Join(path, "nested.json")
	if err := writeFileAtomic(badPath, []byte("x")); err == nil {
		t.Fatalf("expected error writing under regular file")
	}
}
