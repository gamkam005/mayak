package sub

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// noopDeadlineConn имитирует Xray cnc.Connection, у которого Set*Deadline — пустые заглушки (return nil).
type noopDeadlineConn struct {
	net.Conn
}

func (c noopDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (c noopDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (c noopDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

// HIGH-01: зависшее соединение с no-op SetDeadline гарантированно разблокируется и закрывается сторожем.
func TestRelayConnWatchdogUnblocksNoopDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	u1, u2 := net.Pipe()
	defer c2.Close()
	defer u2.Close()

	var canceled atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	wrappedCancel := func() {
		canceled.Store(true)
		cancel()
	}

	start := time.Now()
	_, _ = relayConn(noopDeadlineConn{c1}, noopDeadlineConn{u1}, wrappedCancel, 120*time.Millisecond, 60*time.Millisecond)
	elapsed := time.Since(start)

	if !canceled.Load() || ctx.Err() == nil {
		t.Fatalf("watchdog did not cancel context on idle timeout")
	}
	if elapsed > time.Second {
		t.Fatalf("relayConn took too long to unblock no-op deadline conn: %v", elapsed)
	}
}

// HIGH-02: длинный однонаправленный поток (только up -> conn) не рвётся по idle-таймауту встречной стороны.
func TestRelayConnOneWayTrafficStaysAlive(t *testing.T) {
	clientPeer, conn := net.Pipe()
	up, serverPeer := net.Pipe()
	defer clientPeer.Close()
	defer serverPeer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Постоянно читаем на стороне клиента.
	var recv atomic.Int64
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 1024)
		for {
			n, err := clientPeer.Read(buf)
			recv.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	// Сервер шлёт данные каждые 40 мс в течение 320 мс (> 2x idle=140ms), клиент ничего не шлёт вверх.
	go func() {
		for i := 0; i < 8; i++ {
			time.Sleep(40 * time.Millisecond)
			if _, err := serverPeer.Write([]byte("chunk-data")); err != nil {
				return
			}
		}
		_ = serverPeer.Close()
		_ = clientPeer.Close()
	}()

	got, _ := relayConn(noopDeadlineConn{conn}, noopDeadlineConn{up}, cancel, 140*time.Millisecond, 80*time.Millisecond)
	<-readDone

	want := int64(8 * len("chunk-data"))
	if got != want || recv.Load() != want {
		t.Fatalf("one-way download interrupted: got=%d recv=%d want=%d (ctx=%v)", got, recv.Load(), want, ctx.Err())
	}
}

// MEDIUM-02: конкурентные Reload() и Check() с -race не накладывают rebuild() и не паникуют.
func TestReloadConcurrentCheckSerialized(t *testing.T) {
	link1 := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?encryption=none&security=none#n1"
	link2 := "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443?encryption=none&security=none#n2"

	p := New(Options{
		Links:        link1,
		ProbeWorkers: 2,
		ProbeTimeout: 30 * time.Millisecond,
	})
	p.probeFn = func(ctx context.Context, n *Node, _ string, _ time.Duration) (time.Duration, error) {
		return 5 * time.Millisecond, nil
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			_ = p.Check(context.Background(), false)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			if i%2 == 0 {
				p.Reload(nil, link2)
			} else {
				p.Reload(nil, link1)
			}
		}
	}()
	wg.Wait()
}

// MEDIUM-03: cleanOrphanCacheFiles удаляет только осиротевшие src-uXXXXXXXX.txt и не трогает src-custom.txt.
func TestCleanOrphanCacheFilesStrictPattern(t *testing.T) {
	dir := t.TempDir()
	activeURL := "https://example.com/sub.txt"
	activeFile := "src-" + srcID(activeURL) + ".txt"
	orphanFile := "src-u12345678.txt"
	customFile := "src-custom.txt"

	for _, name := range []string{activeFile, orphanFile, customFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	p := New(Options{
		StateDir: dir,
		Sources:  []Source{{URL: activeURL, Enabled: true}},
	})
	p.cleanOrphanCacheFiles()

	if _, err := os.Stat(filepath.Join(dir, activeFile)); err != nil {
		t.Fatalf("active cache file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, customFile)); err != nil {
		t.Fatalf("non-standard src-custom.txt was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, orphanFile)); !os.IsNotExist(err) {
		t.Fatalf("orphan src-u12345678.txt was not removed: %v", err)
	}
}
