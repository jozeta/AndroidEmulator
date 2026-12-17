# shellcheck shell=sh disable=SC2016
# Stops the frida-server of this app (any version): kill, then kill -9 after
# 3 s (checked again first). A pid that is not our server is left alone.
# Prints "pid none", "state dead", "state foreign", "stopped" or "killed",
# then "end". The pid file is removed only when nothing of ours runs; on
# "state foreign" it stays.
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if { head -c 32 /data/local/tmp/aemu-frida/run/fs.pid 2>/dev/null | tr -cd 0-9; echo ' none'; } | xargs sh -c '
ours() {
  head -c 4096 "/proc/$1/cmdline" 2>/dev/null | tr "\000" "\n" | head -n 1 | grep -qx "/data/local/tmp/aemu-frida/[0-9.]*/aemu-fs"
}
case "$1" in ""|*[!0-9]*) echo "pid none"; exit 0;; esac
kill -0 "$1" 2>/dev/null || { echo "state dead"; exit 0; }
ours "$1" || { echo "state foreign"; exit 3; }
kill "$1" 2>/dev/null
for t in 1 2 3 4 5 6; do
  kill -0 "$1" 2>/dev/null || { echo stopped; exit 0; }
  sleep 0.5
done
if kill -0 "$1" 2>/dev/null && ours "$1"; then
  kill -9 "$1" 2>/dev/null
  echo killed
  exit 0
fi
echo stopped
' sh; then
  rm -f /data/local/tmp/aemu-frida/run/fs.pid
fi
echo end
