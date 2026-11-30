# МАЯК 0.3.7: вкладка «Трафик» в панели — доступ контейнера к API роутера и список mayak-user.
# Что делает (без перерыва: контейнер не перезапускается, новые правила только добавляются):
#   - группа и пользователь mayak-api: только api,read,write, вход только с адреса контейнера;
#     пароль МАЯК 0.3.7 создаёт сам при запуске (/data/mayak-api.pass), скрипт его только читает —
#     пароль не попадает ни в журнал роутера, ни в env, ни на экран;
#   - правило input «mayak-api»: контейнер → TCP 8728 (перед defconf-«drop all not coming from LAN»);
#   - служба api: если выключена — включается только для адреса контейнера;
#   - TCP 80/443 к адресам из mayak-user → в контейнер (как via-mayak), QUIC к ним — reject.
# Список команд, которые МАЯК может выполнять через API, зашит в его коде (internal/ros):
# чтение соединений, DNS-кэша, аренды DHCP, адрес-листов и правка только своих записей mayak-user.
# Порядок: сначала обновить контейнер до 0.3.7 (mayak-upgrade.rsc), потом:
#   /import file-name=mayak-traffic-api.rsc       откат: /import file-name=mayak-traffic-api-remove.rsc
{
# ---- 1. пользователь mayak-api: только API, вход только с адреса контейнера ----
:local ct "mayak"
:if ([:len [/container find where name=$ct]] = 0) do={ :error "mayak-traffic: нет контейнера mayak" }
:local vif [/container get [find where name=$ct] interface]
:local cip [/interface veth get [find where name=$vif] address]
:if ([:typeof $cip] = "array") do={ :set cip ($cip->0) }
:set cip [:tostr $cip]
:if ([:typeof [:find $cip "/"]] = "num") do={ :set cip [:pick $cip 0 [:find $cip "/"]] }
:if ([:len $cip] < 7) do={ :error "mayak-traffic: не удалось узнать адрес контейнера" }
:local ml [/container get [find where name=$ct] mountlists]
:local src ""
:foreach m in=[/container mounts find where list=$ml and dst="/data"] do={ :set src [/container mounts get $m src] }
:if ($src = "") do={ :error "mayak-traffic: у контейнера нет папки /data (mounts) — некуда положить пароль" }
:if ([:pick $src 0 1] = "/") do={ :set src [:pick $src 1 [:len $src]] }
:local pf ($src . "/mayak-api.pass")
:if ([:len [/user group find where name="mayak-api"]] = 0) do={
  /user group add name="mayak-api" policy=api,read,write comment="mayak: Traffic tab API (command whitelist in MAYAK code)"
} else={ /user group set [find where name="mayak-api"] policy=api,read,write }
# пароль создаёт сам МАЯК 0.3.7 при запуске (/data/mayak-api.pass); здесь он только читается из файла
# и ставится пользователю — в журнал роутера пароль пользователя не пишется (в отличие от /file add contents=)
:if ([:len [/file find where name=$pf]] = 0) do={ :error ("mayak-traffic: нет " . $pf . " — сначала обновите контейнер до МАЯК 0.3.7 и запустите его") }
:local p [:tostr [/file get [find where name=$pf] contents]]
:while ([:len $p] > 0 && ([:pick $p ([:len $p] - 1)] = "\n" || [:pick $p ([:len $p] - 1)] = "\r")) do={ :set p [:pick $p 0 ([:len $p] - 1)] }
:if ([:len $p] < 16) do={ :error ("mayak-traffic: пароль в " . $pf . " короче 16 символов") }
:if ([:len [/user find where name="mayak-api"]] = 0) do={
  /user add name="mayak-api" group="mayak-api" address=($cip . "/32") password=$p comment="mayak: Traffic tab API, container only"
} else={ /user set [find where name="mayak-api"] group="mayak-api" address=($cip . "/32") password=$p }
:set p ""
# ---- 2. вход на роутер: контейнер → API 8728 ----
:if ([:len [/ip firewall filter find where comment="mayak-api" and chain=input]] = 0) do={
  :local anchor [/ip firewall filter find where chain=input and comment~"^defconf: drop all not coming from LAN"]
  :if ([:len $anchor] > 0) do={
    /ip firewall filter add chain=input action=accept protocol=tcp src-address=($cip . "/32") dst-port=8728 comment="mayak-api" place-before=($anchor->0)
  } else={
    /ip firewall filter add chain=input action=accept protocol=tcp src-address=($cip . "/32") dst-port=8728 comment="mayak-api"
  }
}
# ---- 3. служба api: только для контейнера ----
:local api [/ip service find where name="api" and dynamic=no]
:local af [:tostr [/ip service get $api available-from]]
:if ([/ip service get $api disabled]) do={
  /ip service set $api available-from=($cip . "/32") disabled=no
} else={
  :if ([:len $af] = 0) do={ :put "mayak-traffic: ВНИМАНИЕ: служба api открыта для всех адресов — лучше ограничить available-from" } else={
    :if ([:typeof [:find $af $cip]] != "num") do={ /ip service set $api available-from=($af . "," . $cip . "/32") }
  }
}
# ---- 4. mayak-user → МАЯК ----
:if ([:len [/ip firewall nat find where dst-address-list="mayak-user" and action=dst-nat]] = 0) do={
  /ip firewall nat add chain=dstnat in-interface-list=LAN src-address=!172.17.0.0/24 protocol=tcp dst-port=80,443 dst-address-list=mayak-user action=dst-nat to-addresses=$cip to-ports=8443 comment=mayak
}
:if ([:len [/ip firewall filter find where dst-address-list="mayak-user" and action=reject]] = 0) do={
  :if ([:len [/ip firewall filter find]] > 0) do={
    /ip firewall filter add chain=forward in-interface-list=LAN protocol=udp dst-port=443 dst-address-list=mayak-user action=reject reject-with=icmp-port-unreachable comment=mayak place-before=([/ip firewall filter find]->0)
  } else={
    /ip firewall filter add chain=forward in-interface-list=LAN protocol=udp dst-port=443 dst-address-list=mayak-user action=reject reject-with=icmp-port-unreachable comment=mayak
  }
}
:log info ("mayak-traffic: API ready for container " . $cip)
:put ("mayak-traffic: готово. Пользователь mayak-api, пароль из " . $pf . ". Вкладка «Трафик» оживёт в течение минуты.")
}
