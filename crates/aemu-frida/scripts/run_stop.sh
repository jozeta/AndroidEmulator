# shellcheck shell=sh disable=SC2016
# Stops one injection run. $1 run id. Kills the aemu-fi (frida-inject) whose
# pid the wrapper wrote, then kill -9 after 3 s; a pid that is not our
# aemu-fi is left alone. Prints "pid none", "state dead", "state foreign",
# "stopped" or "killed", then "end". The run's pid and script files are
# removed in every case.
case "$1" in ''|*[!0-9]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
{ head -c 32 /data/local/tmp/aemu-frida/run/"$1".pid 2>/dev/null | tr -cd 0-9; echo ' none'; } | xargs sh -c '
case "$1" in ""|*[!0-9]*) echo "pid none"; exit 0;; esac
kill -0 "$1" 2>/dev/null || { echo "state dead"; exit 0; }
head -c 4096 "/proc/$1/cmdline" 2>/dev/null | tr "\000" "\n" | head -n 1 | grep -qx "/data/local/tmp/aemu-frida/[0-9.]*/aemu-fi" || { echo "state foreign"; exit 0; }
kill "$1" 2>/dev/null
for t in 1 2 3 4 5 6; do
  kill -0 "$1" 2>/dev/null || { echo stopped; exit 0; }
  sleep 0.5
done
kill -9 "$1" 2>/dev/null
echo killed
' sh
rm -f /data/local/tmp/aemu-frida/run/"$1".pid /data/local/tmp/aemu-frida/run/"$1".js
echo end
