package client

import (
	"testing"
)

// HIGH-03: resetSession(0, ...) не должен сбрасывать уже обновлённую сессию gen == 1.
func TestResetSessionGenZeroProtected(t *testing.T) {
	c, err := New(Options{
		Server: "127.0.0.1:443",
		Secret: "test-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Первое поколение после запуска — gen == 0.
	c.mu.Lock()
	if c.gen != 0 {
		c.mu.Unlock()
		t.Fatalf("initial gen = %d, want 0", c.gen)
	}
	sid0 := c.sid
	c.mu.Unlock()

	// Первый 409 сбрасывает сессию 0 -> 1.
	c.resetSession(0, "first 409")
	c.mu.Lock()
	gen1, sid1 := c.gen, c.sid
	c.mu.Unlock()
	if gen1 != 1 || sid1 == sid0 {
		t.Fatalf("after first reset: gen=%d sidChanged=%v", gen1, sid1 != sid0)
	}

	// Второй запоздавший 409 от gen == 0 НЕ должен сбрасывать новую сессию gen == 1.
	c.resetSession(0, "stale 409 from gen 0")
	c.mu.Lock()
	gen2, sid2 := c.gen, c.sid
	c.mu.Unlock()
	if gen2 != 1 || sid2 != sid1 {
		t.Fatalf("stale gen=0 reset broke gen=1 session: gen=%d sidChanged=%v", gen2, sid2 != sid1)
	}
}
