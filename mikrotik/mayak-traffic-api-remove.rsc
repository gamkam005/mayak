# Откат mayak-traffic-api.rsc (без перерыва). Записи mayak-user без метки «mayak-user:» (ваши ручные) не трогаются.
# Служба api остаётся как есть — если включали её только ради МАЯКа, выключите: /ip service disable api
/ip firewall nat remove [find where dst-address-list="mayak-user" and action=dst-nat]
/ip firewall filter remove [find where dst-address-list="mayak-user" and action=reject]
/ip dns static remove [find where comment~"^mayak-user:"]
/ip firewall address-list remove [find where list="mayak-user" and comment~"^mayak-user:"]
{
:foreach r in=[/ip firewall filter find where chain=input and comment="mayak-api"] do={
  :local s [:tostr [/ip firewall filter get $r src-address]]
  :if ([:typeof [:find $s "/"]] = "num") do={ :set s [:pick $s 0 [:find $s "/"]] }
  /ip firewall filter remove $r
  # открытая сессия API пережила бы удаление пользователя — рвём её соединение
  :if ([:len $s] > 6) do={ /ip firewall connection remove [find where src-address~("^" . $s . ":") and dst-address~":8728\$"] }
}
}
/user remove [find where name="mayak-api"]
/user group remove [find where name="mayak-api"]
# файл /data/mayak-api.pass остаётся: без пользователя он бесполезен, а МАЯК создаёт его только при запуске
