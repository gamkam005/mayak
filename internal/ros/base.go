package ros

// 0.3.11: раздел «Маршруты через МАЯК» в настройках панели — правка базового списка mayak-dst.
// Разрешено только:
//   - добавлять в mayak-dst адрес/подсеть/домен с комментарием «mayak: …»;
//   - удалять из mayak-dst статические записи и динамические адреса, созданные FQDN-записью
//     или FWD-записью удалённого домена;
//   - удалять статические DNS-записи FWD, которые наполняют mayak-dst (или via-mayak).
// Записи mayak-user по-прежнему правятся только методами *User*.

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// BaseList — базовый список назначений через МАЯК на MikroTik.
const BaseList = "mayak-dst"

// BaseCommentPrefix — метка записей базового списка, созданных из панели.
const BaseCommentPrefix = "mayak:"

// baseDNSLists — списки, которые наполняют базовые FWD-записи DNS.
var baseDNSLists = map[string]bool{"mayak-dst": true, "via-mayak": true}

var reBaseComment = regexp.MustCompile(`^[\p{L}\p{N} .:_,\-/@+\[\]]{0,160}$`)

// AllDNS — все статические DNS-записи (только чтение).
func (c *Conn) AllDNS() ([]StaticDNS, error) {
	rows, err := c.run("/ip/dns/static/print", "=.proplist=.id,name,type,forward-to,address-list,match-subdomain,comment,disabled")
	if err != nil {
		return nil, err
	}
	var out []StaticDNS
	for _, r := range rows {
		out = append(out, StaticDNS{ID: r[".id"], Name: strings.ToLower(strings.TrimSuffix(r["name"], ".")), Type: r["type"],
			ForwardTo: r["forward-to"], AddressList: r["address-list"], Comment: r["comment"], MatchSubdomain: r["match-subdomain"] == "true"})
	}
	return out, nil
}

// AddBaseAddress — добавить адрес, подсеть или домен в mayak-dst.
func (c *Conn) AddBaseAddress(addr, comment string) error {
	if !ValidAddress(addr) && !ValidDomain(addr) {
		return fmt.Errorf("неверный адрес %q", addr)
	}
	if !strings.HasPrefix(comment, BaseCommentPrefix) || !reBaseComment.MatchString(comment) {
		return fmt.Errorf("%w: комментарий %q", ErrNotAllowed, comment)
	}
	_, err := c.run("/ip/firewall/address-list/add", "=list="+BaseList, "=address="+addr, "=comment="+comment)
	return err
}

// SetBaseComment — поменять комментарий статической записи mayak-dst.
func (c *Conn) SetBaseComment(id, comment string) error {
	if !strings.HasPrefix(comment, BaseCommentPrefix) || !reBaseComment.MatchString(comment) {
		return fmt.Errorf("%w: комментарий %q", ErrNotAllowed, comment)
	}
	rows, err := c.run("/ip/firewall/address-list/print", "=.proplist=.id,list,dynamic", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0]["list"] != BaseList || rows[0]["dynamic"] == "true" {
		return fmt.Errorf("%w: изменение чужой записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/firewall/address-list/set", "=.id="+id, "=comment="+comment)
	return err
}

// RemoveBaseAddress — удалить запись mayak-dst: статическую или динамическую, созданную
// FQDN/FWD-записью (комментарий «created for …»).
func (c *Conn) RemoveBaseAddress(id string) error {
	rows, err := c.run("/ip/firewall/address-list/print", "=.proplist=.id,list,comment,dynamic", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0]["list"] != BaseList {
		return fmt.Errorf("%w: удаление чужой записи %s", ErrNotAllowed, id)
	}
	if rows[0]["dynamic"] == "true" && !strings.HasPrefix(rows[0]["comment"], "created for ") {
		return fmt.Errorf("%w: удаление динамической записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/firewall/address-list/remove", "=.id="+id)
	return err
}

// RemoveBaseFWD — удалить статическую DNS-запись FWD, наполняющую базовый список.
func (c *Conn) RemoveBaseFWD(id string) error {
	rows, err := c.run("/ip/dns/static/print", "=.proplist=.id,type,address-list,comment", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0]["type"] != "FWD" || !baseDNSLists[rows[0]["address-list"]] ||
		strings.HasPrefix(rows[0]["comment"], CommentPrefix) {
		return fmt.Errorf("%w: удаление чужой DNS-записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/dns/static/remove", "=.id="+id)
	return err
}

// AddBaseFWD — базовая DNS-запись FWD «домен с поддоменами» → address-list mayak-dst.
func (c *Conn) AddBaseFWD(domain, fwd, list, comment string, matchSub bool) error {
	if !ValidDomain(domain) {
		return fmt.Errorf("неверный домен %q", domain)
	}
	if net.ParseIP(fwd) == nil && fwd != "mayak-doh" {
		return fmt.Errorf("неверный DNS для пересылки %q", fwd)
	}
	if !baseDNSLists[list] {
		return fmt.Errorf("%w: список %q", ErrNotAllowed, list)
	}
	if !strings.HasPrefix(comment, BaseCommentPrefix) || !reBaseComment.MatchString(comment) {
		return fmt.Errorf("%w: комментарий %q", ErrNotAllowed, comment)
	}
	ms := "no"
	if matchSub {
		ms = "yes"
	}
	_, err := c.run("/ip/dns/static/add", "=name="+domain, "=type=FWD", "=forward-to="+fwd, "=match-subdomain="+ms,
		"=address-list="+list, "=comment="+comment)
	return err
}

// IsBaseDNS — FWD-запись, наполняющая базовый список (не созданная «Моими добавлениями»).
func IsBaseDNS(d StaticDNS) bool {
	return d.Type == "FWD" && baseDNSLists[d.AddressList] && !strings.HasPrefix(d.Comment, CommentPrefix)
}

// RemoveManualUserEntry — удалить из mayak-user статическую запись, добавленную на роутере
// руками (без метки «mayak-user:»), по просьбе пользователя из панели.
func (c *Conn) RemoveManualUserEntry(id string) error {
	rows, err := c.run("/ip/firewall/address-list/print", "=.proplist=.id,list,dynamic", "?.id="+id)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0]["list"] != UserList || rows[0]["dynamic"] == "true" {
		return fmt.Errorf("%w: удаление чужой записи %s", ErrNotAllowed, id)
	}
	_, err = c.run("/ip/firewall/address-list/remove", "=.id="+id)
	return err
}
