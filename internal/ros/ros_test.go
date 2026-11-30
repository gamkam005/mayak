package ros_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"mayak/internal/ros"
	"mayak/internal/ros/rosfake"
)

func TestWordLengthRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 0x7f, 0x80, 0x3fff, 0x4000, 0x1fffff, 0x200000, 0x300000} {
		w := strings.Repeat("a", n)
		b := ros.EncodeSentence(w)
		got, err := ros.ReadSentence(bufio.NewReader(bytes.NewReader(b)))
		if n == 0 {
			if err != nil || len(got) != 0 {
				t.Fatalf("пустое слово: %v %v", got, err)
			}
			continue
		}
		if err != nil || len(got) != 1 || len(got[0]) != n {
			t.Fatalf("длина %d: %v", n, err)
		}
	}
}

func dial(t *testing.T) (*rosfake.Server, *ros.Conn) {
	t.Helper()
	s, err := rosfake.Start("mayak-api", "секрет")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	c, err := ros.Dial(context.Background(), s.Addr(), "mayak-api", "секрет")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return s, c
}

func TestLoginFailureHidesPassword(t *testing.T) {
	s, err := rosfake.Start("mayak-api", "верный")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = ros.Dial(context.Background(), s.Addr(), "mayak-api", "НЕВЕРНЫЙ-пароль")
	if err == nil || strings.Contains(err.Error(), "НЕВЕРНЫЙ") {
		t.Fatalf("ждали ошибку входа без пароля в тексте, получили %v", err)
	}
}

func TestWhitelistBlocksOtherCommands(t *testing.T) {
	s, c := dial(t)
	for _, cmd := range []string{"/system/reboot", "/user/add", "/ip/firewall/filter/add", "/container/stop", "/system/script/run", "/ip/dhcp-server/lease/remove"} {
		if _, err := ros.RunForTest(c, cmd); !errors.Is(err, ros.ErrNotAllowed) {
			t.Fatalf("%s: ждали отказ, получили %v", cmd, err)
		}
	}
	for _, cmd := range s.Commands() {
		if cmd != "/login" && cmd != "/system/identity/print" {
			t.Fatalf("на роутер ушла команда %s", cmd)
		}
	}
	if _, err := c.AddressList("admin-only"); !errors.Is(err, ros.ErrNotAllowed) {
		t.Fatalf("чтение чужого списка: %v", err)
	}
}

func TestWritesOnlyMayakUser(t *testing.T) {
	s, c := dial(t)
	foreign := s.Put("/ip/firewall/address-list", map[string]string{"list": "mayak-dst", "address": "1.1.1.1", "comment": "mayak-user: подделка"})
	noTag := s.Put("/ip/firewall/address-list", map[string]string{"list": "mayak-user", "address": "2.2.2.2", "comment": "руками"})
	if err := c.AddUserAddress("example.com", "mayak-user: example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddUserAddress("8.8.8.0/24", "чужой комментарий"); !errors.Is(err, ros.ErrNotAllowed) {
		t.Fatalf("комментарий без метки: %v", err)
	}
	if err := c.AddUserAddress("192.168.1.1", "mayak-user: x"); err == nil {
		t.Fatal("локальный адрес принят")
	}
	if err := c.AddUserAddress("a.com; /system reboot", "mayak-user: x"); err == nil {
		t.Fatal("мусор вместо домена принят")
	}
	if err := c.RemoveUserAddress(foreign); !errors.Is(err, ros.ErrNotAllowed) {
		t.Fatalf("удаление из mayak-dst: %v", err)
	}
	if err := c.RemoveUserAddress(noTag); !errors.Is(err, ros.ErrNotAllowed) {
		t.Fatalf("удаление записи без метки: %v", err)
	}
	if err := c.AddUserFWD("example.com", "8.8.4.4", "mayak-user: example.com"); err != nil {
		t.Fatal(err)
	}
	other := s.Put("/ip/dns/static", map[string]string{"name": "router.lan", "type": "A", "address": "192.168.50.1"})
	if err := c.RemoveUserFWD(other); !errors.Is(err, ros.ErrNotAllowed) {
		t.Fatalf("удаление чужой DNS-записи: %v", err)
	}
	rows := s.Rows("/ip/dns/static")
	if len(rows) != 2 || rows[0]["type"] != "FWD" || rows[0]["address-list"] != "mayak-user" || rows[0]["match-subdomain"] != "yes" {
		t.Fatalf("FWD-запись: %v", rows)
	}
}
