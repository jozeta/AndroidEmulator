# shellcheck shell=sh disable=SC2016
# Stops one injection run. $1 run id. The pid file names our wrapper shell
# (until it execs) or aemu-fi (frida-inject) itself: the same pid. Either is
# "ours": aemu-fi with this run's script, or a shell whose command line holds
# the wrapper's marker line and this run id. Ours is killed, then kill -9
# after 3 s (checked again first). Prints "pid none", "state dead",
# "state foreign", "stopped" or "killed", then "end".
#
# The run's pid and script files are removed only when nothing of ours runs
# (no pid, a dead pid, stopped or killed). On "state foreign" they stay, so a
# later stop can still find the run.
case "$1" in ''|*[!0-9]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if { head -c 32 /data/local/tmp/aemu-frida/run/"$1".pid 2>/dev/null | tr -cd 0-9; echo ' none'; } | xargs sh -c '
ours() {
  if head -c 4096 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | head -n 1 | grep -qx "/data/local/tmp/aemu-frida/[0-9.]*/aemu-fi"; then
    head -c 4096 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | grep -qxF "/data/local/tmp/aemu-frida/run/$1.js"
    return
  fi
  head -c 16384 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | grep -qxF "# aemu-frida inject wrapper" || return 1
  head -c 16384 "/proc/$2/cmdline" 2>/dev/null | tr "\000" "\n" | tail -n 3 | head -n 1 | grep -qxF "$1"
}
case "$2" in ""|*[!0-9]*) echo "pid none"; exit 0;; esac
kill -0 "$2" 2>/dev/null || { echo "state dead"; exit 0; }
ours "$1" "$2" || { echo "state foreign"; exit 3; }
kill "$2" 2>/dev/null
for t in 1 2 3 4 5 6; do
  kill -0 "$2" 2>/dev/null || { echo stopped; exit 0; }
  sleep 0.5
done
if kill -0 "$2" 2>/dev/null && ours "$1" "$2"; then
  kill -9 "$2" 2>/dev/null
  echo killed
  exit 0
fi
echo stopped
' sh "$1"; then
  rm -f /data/local/tmp/aemu-frida/run/"$1".pid /data/local/tmp/aemu-frida/run/"$1".js
fi
echo end
