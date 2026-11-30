# МАЯК: откат к предыдущей версии после mayak-upgrade.rsc (одна команда).
# Запуск: /import file-name=mayak-rollback.rsc
# Текущий контейнер останавливается и остаётся как «mayak-bad», «mayak-prev» снова становится «mayak».
# Перерыв ~10–20 с.
:local ct "mayak"
:if ([:len [/container find where name=($ct . "-prev")]] = 0) do={ :error "mayak-rollback: нет mayak-prev — откатывать не к чему" }
:foreach c in=[/container find where name=($ct . "-bad")] do={ /container remove $c }
:delay 2s
:if ([:len [/container find where name=$ct and (running or healthy)]] > 0) do={ /container stop [find where name=$ct] }
:local n 0
:while ([:len [/container find where name=$ct and (running or healthy)]] > 0 && $n < 30) do={ :delay 1s; :set n ($n + 1) }
:if ([:len [/container find where name=$ct]] > 0) do={ /container set [find where name=$ct] name=($ct . "-bad") start-on-boot=no }
/container set [find where name=($ct . "-prev")] name=$ct start-on-boot=yes
/container start [find where name=$ct]
:set n 0
:while ([:len [/container find where name=$ct and (running or healthy)]] = 0 && $n < 30) do={ :delay 1s; :set n ($n + 1) }
:if ([:len [/container find where name=$ct and (running or healthy)]] > 0) do={
  :local tag [/container get [find where name=$ct] tag]
  :log warning ("mayak-rollback: вернул " . $tag)
  :put ("mayak-rollback: работает " . $tag)
} else={
  :error "mayak-rollback: прежний контейнер не запустился — смотрите /log print where topics~\"container\""
}
