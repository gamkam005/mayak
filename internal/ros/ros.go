// Package ros — минимальный клиент RouterOS API (порт 8728) для вкладки «Трафик».
//
// Наружу торчат только узкие типизированные методы (Guard): чтение соединений,
// DNS-кэша, аренд DHCP и списков адресов, а запись — только в список mayak-user и
// в статические DNS-записи FWD с комментарием «mayak-user:». Любая другая команда
// отклоняется ещё до отправки на роутер (белый список allowed ниже), так что даже
// при ошибке в коде панели контейнер не сможет поменять что-то ещё.
package ros

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// UserList — единственный список адресов, в который МАЯК может писать.
const UserList = "mayak-user"

// CommentPrefix — метка всего, что МАЯК создал сам (только это он может удалить).
const CommentPrefix = "mayak-user:"

// ReadLists — списки, которые МАЯК может читать.
var ReadLists = map[string]bool{"mayak-dst": true, UserList: true, "mayak_client": true}

// allowed — белый список команд API. Значение — пишет ли команда.
var allowed = map[string]bool{
	"/login":                           false,
	"/system/identity/print":           false,
	"/ip/firewall/connection/print":    false,
	"/ip/dns/cache/print":              false,
	"/ip/dns/print":                    false,
	"/ip/address/print":                false,
	"/ip/dhcp-server/lease/print":      false,
	"/ip/firewall/address-list/print":  false,
	"/ip/firewall/address-list/add":    true,
	"/ip/firewall/address-list/remove": true,
	"/ip/firewall/address-list/set":    true,
	"/ip/dns/static/print":             false,
	"/ip/dns/static/add":               true,
	"/ip/dns/static/remove":            true,
}

// ErrNotAllowed — команда не из белого списка.
var ErrNotAllowed = errors.New("ros: команда не разрешена")

// Trap — ошибка, которую вернул роутер (!trap).
type Trap struct{ Msg string }

func (t *Trap) Error() string { return "routeros: " + t.Msg }

// ---------- протокол ----------

func encodeLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x4000:
		n |= 0x8000
		return []byte{byte(n >> 8), byte(n)}
	case n < 0x200000:
		n |= 0xC00000
		return []byte{byte(n >> 16), byte(n >> 8), byte(n)}
	case n < 0x10000000:
		return []byte{0xE0 | byte(n>>24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{0xF0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

func readLen(r *bufio.Reader) (int, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	var n, extra int
	switch {
	case b&0x80 == 0:
		return int(b), nil
	case b&0xC0 == 0x80:
		n, extra = int(b&0x3F), 1
	case b&0xE0 == 0xC0:
		n, extra = int(b&0x1F), 2
	case b&0xF0 == 0xE0:
		n, extra = int(b&0x0F), 3
	case b == 0xF0:
		n, extra = 0, 4
	default:
		return 0, fmt.Errorf("ros: неверная длина слова 0x%02x", b)
	}
	for i := 0; i < extra; i++ {
		c, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		n = n<<8 | int(c)
	}
	if n > 16<<20 {
		return 0, fmt.Errorf("ros: слово слишком длинное (%d)", n)
	}
	return n, nil
}

// EncodeSentence — предложение API (слова + пустое слово).
func EncodeSentence(words ...string) []byte {
	var out []byte
	for _, w := range words {
		out = append(out, encodeLen(len(w))...)
		out = append(out, w...)
	}
	return append(out, 0)
}

// ReadSentence читает одно предложение.
func ReadSentence(r *bufio.Reader) ([]string, error) {
	var words []string
	for {
		n, err := readLen(r)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return words, nil
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		words = append(words, string(b))
	}
}

// ---------- соединение ----------

// Conn — одно соединение с API. Методы безопасны для параллельного вызова (по очереди).
type Conn struct {
	mu sync.Mutex
	c  net.Conn
	r  *bufio.Reader
}

// Dial подключается и входит. Пароль нигде не сохраняется и не пишется в журнал.
func Dial(ctx context.Context, addr, user, pass string) (*Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := &Conn{c: nc, r: bufio.NewReaderSize(nc, 64<<10)}
	if _, err := c.run("/login", "=name="+user, "=password="+pass); err != nil {
		_ = nc.Close()
		var t *Trap
		if errors.As(err, &t) {
			return nil, fmt.Errorf("вход в API роутера не удался (%s)", t.Msg)
		}
		return nil, err
	}
	return c, nil
}

// Close закрывает соединение.
func (c *Conn) Close() error { return c.c.Close() }

// run — одна команда; только из белого списка.
func (c *Conn) run(cmd string, args ...string) ([]map[string]string, error) {
	if _, ok := allowed[cmd]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, cmd)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.c.SetDeadline(time.Now().Add(20 * time.Second))
	defer func() { _ = c.c.SetDeadline(time.Time{}) }()
	if _, err := c.c.Write(EncodeSentence(append([]string{cmd}, args...)...)); err != nil {
		return nil, err
	}
	var out []map[string]string
	var trap error
	for {
		s, err := ReadSentence(c.r)
		if err != nil {
			return nil, err
		}
		if len(s) == 0 {
			continue
		}
		kv := map[string]string{}
		for _, w := range s[1:] {
			if strings.HasPrefix(w, "=") {
				if i := strings.IndexByte(w[1:], '='); i >= 0 {
					kv[w[1:i+1]] = w[i+2:]
				}
			}
		}
		switch s[0] {
		case "!re":
			out = append(out, kv)
		case "!trap":
			if trap == nil {
				trap = &Trap{Msg: kv["message"]}
			}
		case "!fatal":
			return nil, &Trap{Msg: strings.Join(s[1:], " ")}
		case "!done":
			if trap != nil {
				return nil, trap
			}
			if len(kv) > 0 && len(out) == 0 {
				out = append(out, kv) // =ret= у add
			}
			return out, nil
		}
	}
}
