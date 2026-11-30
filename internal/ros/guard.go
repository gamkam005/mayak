package ros

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Conntrack — одна запись /ip/firewall/connection.
type Conntrack struct {
	ID        string
	Proto     string
	Src       string // IP клиента
	SrcPort   string
	Dst       string // исходный адрес назначения
	DstPort   string
	ReplySrc  string // куда на самом деле ушло (после dst-nat)
	ReplyPort string
	TCPState  string
	OrigBytes int64
	ReplBytes int64
	OrigPkts  int64
	ReplPkts  int64
	DstNAT    bool
	Timeout   string
}

// CacheEntry — запись DNS-кэша роутера.
type CacheEntry struct{ Name, Type, Data string }

// Lease — аренда DHCP.
type Lease struct{ Address, MAC, HostName, Comment string }

// ListEntry — запись списка адресов.
type ListEntry struct {
	ID, List, Address, Comment string
	Dynamic                    bool
}

// StaticDNS — статическая DNS-запись.
type StaticDNS struct {
	ID, Name, Type, ForwardTo, AddressList, Comment string
	MatchSubdomain                                  bool
}

func splitHostPort(s, port string) (string, string) {
	if port != "" {
		return s, port
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return s, ""
}

func atoi64(s string) int64 {
	var n int64
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int64(c-'0')
		}
	}
	return n
}

// Connections — таблица соединений (только нужные поля).
func (c *Conn) Connections() ([]Conntrack, error) {
	rows, err := c.run("/ip/firewall/connection/print",
		"=.proplist=.id,protocol,src-address,src-port,dst-address,dst-port,reply-src-address,reply-src-port,tcp-state,orig-bytes,repl-bytes,orig-packets,repl-packets,dstnat,timeout")
	if err != nil {
		return nil, err
	}
	out := make([]Conntrack, 0, len(rows))
	for _, r := range rows {
		k := Conntrack{ID: r[".id"], Proto: r["protocol"], TCPState: r["tcp-state"], Timeout: r["timeout"],
			OrigBytes: atoi64(r["orig-bytes"]), ReplBytes: atoi64(r["repl-bytes"]),
			OrigPkts: atoi64(r["orig-packets"]), ReplPkts: atoi64(r["repl-packets"]), DstNAT: r["dstnat"] == "true"}
		k.Src, k.SrcPort = splitHostPort(r["src-address"], r["src-port"])
		k.Dst, k.DstPort = splitHostPort(r["dst-address"], r["dst-port"])
		k.ReplySrc, k.ReplyPort = splitHostPort(r["reply-src-address"], r["reply-src-port"])
		out = append(out, k)
	}
	return out, nil
}

// DNSCache — записи A/AAAA/CNAME из кэша роутера.
func (c *Conn) DNSCache() ([]CacheEntry, error) {
	rows, err := c.run("/ip/dns/cache/print", "=.proplist=name,type,data")
	if err != nil {
		return nil, err
	}
	var out []CacheEntry
	for _, r := range rows {
		t := r["type"]
		if t == "" || t == "A" || t == "AAAA" || t == "CNAME" {
			out = append(out, CacheEntry{Name: strings.TrimSuffix(r["name"], "."), Type: t, Data: strings.TrimSuffix(r["data"], ".")})
		}
	}
	return out, nil
}

// DNSServers — серверы, заданные в /ip dns (для FWD-записей), и включён ли общий DoH.
func (c *Conn) DNSServers() (servers []string, doh bool, err error) {
	rows, err := c.run("/ip/dns/print", "=.proplist=servers,dynamic-servers,use-doh-server")
	if err != nil || len(rows) == 0 {
		return nil, false, err
	}
	for _, k := range []string{"servers", "dynamic-servers"} {
		for _, s := range strings.Split(rows[0][k], ",") {
			if s = strings.TrimSpace(s); s != "" && net.ParseIP(s) != nil {
				servers = append(servers, s)
			}
		}
	}
	return servers, strings.TrimSpace(rows[0]["use-doh-server"]) != "", nil
}

// Leases — аренды DHCP (имена устройств).
func (c *Conn) Leases() ([]Lease, error) {
	rows, err := c.run("/ip/dhcp-server/lease/print", "=.proplist=address,active-address,mac-address,host-name,comment")
	if err != nil {
		return nil, err
	}
	out := make([]Lease, 0, len(rows))
	for _, r := range rows {
		a := r["active-address"]
		if a == "" {
			a = r["address"]
		}
		out = append(out, Lease{Address: a, MAC: r["mac-address"], HostName: r["host-name"], Comment: r["comment"]})
	}
	return out, nil
}

// AddressList — записи одного из разрешённых списков.
func (c *Conn) AddressList(list string) ([]ListEntry, error) {
	if !ReadLists[list] {
		return nil, fmt.Errorf("%w: чтение списка %q", ErrNotAllowed, list)
	}
	rows, err := c.run("/ip/firewall/address-list/print", "=.proplist=.id,list,address,comment,dynamic", "?list="+list)
	if err != nil {
		return nil, err
	}
	out := make([]ListEntry, 0, len(rows))
	for _, r := range rows {
		if r["list"] != list {
			continue
		}
		out = append(out, ListEntry{ID: r[".id"], List: r["list"], Address: r["address"], Comment: r["comment"], Dynamic: r["dynamic"] == "true"})
	}
	return out, nil
}

var (
	reDomain  = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reComment = regexp.MustCompile(`^[\p{L}\p{N} .:_\-/@+]{0,120}$`)
)

// ValidDomain — имя, которое можно отдать роутеру.
func ValidDomain(s string) bool {
	if len(s) > 253 || !reDomain.MatchString(s) || strings.Contains(s, "..") {
		return false
	}
	tld := s[strings.LastIndexByte(s, '.')+1:]
	return strings.IndexFunc(tld, func(r rune) bool { return r < '0' || r > '9' }) >= 0 // не IP
}

// ValidAddress — IP или подсеть (не локальная).
func ValidAddress(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		var n *net.IPNet
		var err error
		ip, n, err = net.ParseCIDR(s)
		if err != nil {
			return false
		}
		if ones, _ := n.Mask.Size(); ones < 8 {
			return false
		}
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast())
}

func checkComment(cm string) error {
	if !strings.HasPrefix(cm, CommentPrefix) || !reComment.MatchString(cm) {
		return fmt.Errorf("%w: комментарий %q", ErrNotAllowed, cm)
	}
	return nil
}

// AddUserAddress — добавить адрес, подсеть или домен (FQDN-запись) в mayak-user.
func (c *Conn) AddUserAddress(addr, comment string) error {
	if !ValidAddress(addr) && !ValidDomain(addr) {
		return fmt.Errorf("неверный адрес %q", addr)
	}
	if err := checkComment(comment); err != nil {
		return err
	}
	_, err := c.run("/ip/firewall/address-list/add", "=list="+UserList, "=address="+addr, "=comment="+comment)
	return err
}

// RemoveUserAddress — удалить запись, только если она из mayak-user и создана МАЯКом.
func (c *Conn) RemoveUserAddress(id string) error {
	rows, err := c.run("/ip/firewall/address-list/print", "=.proplist=.id,list,comment,dynamic", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return fmt.Errorf("%w: удаление чужой записи %s", ErrNotAllowed, id)
	}
	own := strings.HasPrefix(rows[0]["comment"], CommentPrefix) ||
		(rows[0]["dynamic"] == "true" && strings.HasPrefix(rows[0]["comment"], "created for ")) // от нашей FWD-записи
	if len(rows) != 1 || rows[0]["list"] != UserList || !own {
		return fmt.Errorf("%w: удаление чужой записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/firewall/address-list/remove", "=.id="+id)
	return err
}

// UserDNS — FWD-записи, созданные МАЯКом.
func (c *Conn) UserDNS() ([]StaticDNS, error) {
	rows, err := c.run("/ip/dns/static/print", "=.proplist=.id,name,type,forward-to,address-list,match-subdomain,comment")
	if err != nil {
		return nil, err
	}
	var out []StaticDNS
	for _, r := range rows {
		if !strings.HasPrefix(r["comment"], CommentPrefix) {
			continue
		}
		out = append(out, StaticDNS{ID: r[".id"], Name: r["name"], Type: r["type"], ForwardTo: r["forward-to"],
			AddressList: r["address-list"], Comment: r["comment"], MatchSubdomain: r["match-subdomain"] == "true"})
	}
	return out, nil
}

// AddUserFWD — «домен с поддоменами»: роутер пересылает запросы *.domain на fwd
// и складывает ответы в mayak-user.
func (c *Conn) AddUserFWD(domain, fwd, comment string) error {
	if !ValidDomain(domain) {
		return fmt.Errorf("неверный домен %q", domain)
	}
	if net.ParseIP(fwd) == nil {
		return fmt.Errorf("неверный DNS для пересылки %q", fwd)
	}
	if err := checkComment(comment); err != nil {
		return err
	}
	_, err := c.run("/ip/dns/static/add", "=name="+domain, "=type=FWD", "=forward-to="+fwd, "=match-subdomain=yes",
		"=address-list="+UserList, "=comment="+comment)
	return err
}

// RemoveUserFWD — удалить FWD-запись, только если её создал МАЯК.
func (c *Conn) RemoveUserFWD(id string) error {
	rows, err := c.run("/ip/dns/static/print", "=.proplist=.id,comment,address-list", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["comment"], CommentPrefix) {
		return fmt.Errorf("%w: удаление чужой DNS-записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/dns/static/remove", "=.id="+id)
	return err
}

// Identity — имя роутера (проверка связи).
func (c *Conn) Identity() (string, error) {
	rows, err := c.run("/system/identity/print")
	if err != nil || len(rows) == 0 {
		return "", err
	}
	return rows[0]["name"], nil
}

// RouterAddresses — адреса самого роутера (его собственные соединения в ленту не попадают).
func (c *Conn) RouterAddresses() ([]string, error) {
	rows, err := c.run("/ip/address/print", "=.proplist=address")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		a := r["address"]
		if i := strings.IndexByte(a, '/'); i >= 0 {
			a = a[:i]
		}
		out = append(out, a)
	}
	return out, nil
}

// AddUserDNSAddress — IP, под которым роутер только что резолвил имя из «домена с
// поддоменами»: временная запись (timeout) в mayak-user с комментарием «mayak-user: dns <домен>».
func (c *Conn) AddUserDNSAddress(ip, domain, timeout string) error {
	if net.ParseIP(ip) == nil || !ValidAddress(ip) {
		return fmt.Errorf("неверный адрес %q", ip)
	}
	if !ValidDomain(domain) {
		return fmt.Errorf("неверный домен %q", domain)
	}
	if !regexp.MustCompile(`^[0-9]{1,3}[dhms]$`).MatchString(timeout) {
		return fmt.Errorf("неверный timeout %q", timeout)
	}
	_, err := c.run("/ip/firewall/address-list/add", "=list="+UserList, "=address="+ip, "=timeout="+timeout,
		"=comment="+CommentPrefix+" dns "+domain)
	return err
}
