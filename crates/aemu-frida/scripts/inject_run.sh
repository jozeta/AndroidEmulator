# shellcheck shell=sh
# aemu-frida inject wrapper
# (run_stop.sh recognises this shell by the line above, before it execs.)
# Runs aemu-fi (frida-inject) with the run's script. $1 version, $2 run id,
# $3 -f (spawn a package) or -p (attach to a pid), $4 the package or pid.
# Writes this shell's pid to run/<id>.pid and then execs aemu-fi, so the pid
# file names this shell and then aemu-fi itself: the same pid. Its output is
# aemu-fi's: plain console lines and one JSON object per line for send() and
# errors.
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
case "$2" in ''|*[!0-9]*) echo 'error arguments'; exit 64;; esac
case "$3" in
  -f) case "$4" in ''|[!A-Za-z]*|*[!A-Za-z0-9._]*) echo 'error arguments'; exit 64;; esac;;
  -p) case "$4" in ''|0*|*[!0-9]*) echo 'error arguments'; exit 64;; esac;;
  *) echo 'error arguments'; exit 64;;
esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ] || [ ! -f /data/local/tmp/aemu-frida/run/"$2".js ] || [ -L /data/local/tmp/aemu-frida/run/"$2".js ]; then
  echo 'error script'; exit 66
fi
if [ -L /data/local/tmp/aemu-frida/"$1" ] || [ ! -f /data/local/tmp/aemu-frida/"$1"/aemu-fi ] || [ ! -x /data/local/tmp/aemu-frida/"$1"/aemu-fi ]; then
  echo 'error missing'; exit 67
fi
rm -f /data/local/tmp/aemu-frida/run/"$2".pid || { echo 'error pid'; exit 68; }
echo $$ > /data/local/tmp/aemu-frida/run/"$2".pid || { echo 'error pid'; exit 68; }
exec /data/local/tmp/aemu-frida/"$1"/aemu-fi "$3" "$4" -s /data/local/tmp/aemu-frida/run/"$2".js -R qjs
