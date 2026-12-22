# МАЯК: обновление контейнера на RouterOS 7 одной командой; откат — mayak-rollback.rsc.
#
# Перед запуском положите новый образ в Files (WinBox → Files, перетащить; или
#   scp mayak-container-full-armv7.tar admin@<роутер>:/
# — /tool fetch не нужен, работает и в device-mode home) и впишите его имя в $image.
# Запуск: /import file-name=mayak-upgrade.rsc   (без verbose=yes)
#
# Что делает:
#  1. рядом с работающим контейнером «mayak» создаёт «mayak-new» из нового образа в НОВОЙ
#     папке root-dir (интерфейс, envlist, mountlist, DNS, память — как у текущего) и ждёт
#     распаковки (1–2 мин на RB4011). Всё это время МАЯК работает как раньше;
#  2. останавливает старый, переименовывает его в «mayak-prev» (папка и образ остаются для
#     отката), новый — в «mayak», запускает. Перерыв — только этот шаг: ~10–20 с;
#  3. если новый не запустился за 30 с — сам возвращает старый.
# Предыдущий «mayak-prev» (от позапрошлой версии) и «mayak-bad» удаляются в начале.

:local image "mayak-container-full-armv7.tar"
:local ct "mayak"

:if ([:len [/file find where name=$image]] = 0) do={ :error ("mayak-upgrade: нет файла " . $image . " в Files") }
:local cur [/container find where name=$ct]
:if ([:len $cur] = 0) do={ :error "mayak-upgrade: нет контейнера mayak — сначала mayak-install.rsc" }

# старые копии: позапрошлая версия и неудачная
:foreach c in=[/container find where (name=($ct . "-prev") or name=($ct . "-bad") or name=($ct . "-new")) running] do={ /container stop $c; :delay 12s }
:foreach c in=[/container find where (name=($ct . "-prev") or name=($ct . "-bad") or name=($ct . "-new"))] do={ /container remove $c }
:delay 3s

# уникальная папка: /mayak-root-<дата><время>
:local s ([/system clock get date] . [/system clock get time])
:local id ""
:for i from=0 to=([:len $s] - 1) do={ :local ch [:pick $s $i]; :if ($ch ~ "[0-9]") do={ :set id ($id . $ch) } }
:local root ("/mayak-root-" . $id)

:local opts {"interface"=[/container get $cur interface]; "mountlists"=[/container get $cur mountlists]; "envlists"=[/container get $cur envlists]; "dns"=[/container get $cur dns]; "memory-high"=[/container get $cur memory-high]}
/container add name=($ct . "-new") file=$image root-dir=$root interface=($opts->"interface") \
  logging=yes start-on-boot=no restart-policy=on-failure restart-interval=10s comment=mayak
:local new [/container find where name=($ct . "-new")]
# необязательные свойства переносим, только если они заданы (пустое dns= RouterOS не принимает)
:foreach k in={"mountlists";"envlists";"dns";"memory-high"} do={
  :local v ($opts->$k)
  :if ([:len [:tostr $v]] > 0) do={
    :if ($k = "mountlists") do={ /container set $new mountlists=$v }
    :if ($k = "envlists") do={ /container set $new envlists=$v }
    :if ($k = "dns") do={ /container set $new dns=$v }
    :if ($k = "memory-high") do={ /container set $new memory-high=$v }
  }
}
# переносим memory-max, если свойство поддерживается текущей версией RouterOS и задано на старом контейнере (M-09)
:do {
  :local mmax [/container get $cur memory-max]
  :if ([:len [:tostr $mmax]] > 0) do={ /container set $new memory-max=$mmax }
} on-error={}
:put ("mayak-upgrade: распаковка " . $image . " в " . $root . " …")
:local n 0
:while ([:len [/container find where name=($ct . "-new") stopped]] = 0 && $n < 120) do={ :delay 2s; :set n ($n + 1) }
:if ([:len [/container find where name=($ct . "-new") stopped]] = 0) do={ :error "mayak-upgrade: образ не распаковался за 4 мин — текущий МАЯК не тронут" }

:put "mayak-upgrade: переключение (перерыв ~10–20 с)"
/container stop [find where name=$ct]
:set n 0
:while ([:len [/container find where name=$ct and (running or healthy)]] > 0 && $n < 30) do={ :delay 1s; :set n ($n + 1) }
/container set [find where name=$ct] name=($ct . "-prev") start-on-boot=no
/container set [find where name=($ct . "-new")] name=$ct start-on-boot=yes
/container start [find where name=$ct]
:set n 0
:while ([:len [/container find where name=$ct and (running or healthy)]] = 0 && $n < 30) do={ :delay 1s; :set n ($n + 1) }
:delay 5s
:if ([:len [/container find where name=$ct and (running or healthy)]] > 0) do={
  :local tag [/container get [find where name=$ct] tag]
  :log warning ("mayak-upgrade: запущен " . $tag . " (" . $root . "); откат: /import file-name=mayak-rollback.rsc")
  :put ("mayak-upgrade: готово, " . $tag . ". Откат: /import file-name=mayak-rollback.rsc")
} else={
  :log error "mayak-upgrade: новый контейнер не запустился — возвращаю прежний"
  /container stop [find where name=$ct]
  :delay 3s
  /container set [find where name=$ct] name=($ct . "-bad") start-on-boot=no
  /container set [find where name=($ct . "-prev")] name=$ct start-on-boot=yes
  /container start [find where name=$ct]
  :error "mayak-upgrade: новый не запустился, прежний возвращён (новый оставлен как mayak-bad)"
}
