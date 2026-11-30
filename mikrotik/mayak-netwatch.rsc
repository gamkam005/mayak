# МАЯК: страховка без scheduler (подходит и для device-mode home, где scheduler и fetch запрещены).
# Netwatch раз в 10 с открывает TCP к приёму перенаправления 172.17.0.2:8443. Если МАЯК не отвечает,
# правила перенаправления (comment=mayak: dst-nat/socksify и запрет QUIC) выключаются — устройства
# идут напрямую, как без МАЯКа. Когда МАЯК снова отвечает — правила включаются.
# В штатном состоянии ничего не меняет (включает уже включённое).
# Запуск: /import file-name=mayak-netwatch.rsc   Откат: /tool netwatch remove [find name=mayak-failover]
/tool netwatch remove [find name="mayak-failover"]
/tool netwatch add name=mayak-failover type=tcp-conn host=172.17.0.2 port=8443 interval=10s timeout=3s \
  comment="mayak-failover: container 8443" \
  down-script="/ip firewall nat disable [find where comment=\"mayak\" and (action=dst-nat or action=socksify)]; /ip firewall filter disable [find where comment=\"mayak\" and action=reject]; :log warning \"mayak-failover: DOWN - redirect disabled, clients go direct\"" \
  up-script="/ip firewall nat enable [find where comment=\"mayak\" and (action=dst-nat or action=socksify)]; /ip firewall filter enable [find where comment=\"mayak\" and action=reject]; :log warning \"mayak-failover: UP - redirect enabled\""
:put "mayak: netwatch mayak-failover добавлен"
