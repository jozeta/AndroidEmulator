# shellcheck shell=sh disable=SC2016
# Starts aemu-fs (frida-server) as root on the device's 127.0.0.1 with a token.
# $1 version, $2 port. The token (32 lower-hex digits) is the first line of
# stdin, so it is never in the host's adb command line; only its hex digits
# reach the inner script, as an argument through xargs. Every value arrives
# as a positional argument; this text never changes. Prints "started <pid>",
# or "error <what>" and exits non-zero. When the pid file can't be written,
# the server just started is killed again ("error pid").
#
# The token is on frida-server's own command line (--token): unavoidable, as
# frida-server takes it nowhere else. Apps can't read it (/proc is mounted
# hidepid for apps); root and the shell user can.
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
case "$2" in ''|0*|*[!0-9]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ] || [ -L /data/local/tmp/aemu-frida/srv ] || [ -L /data/local/tmp/aemu-frida/"$1" ]; then
  echo 'error folder'; exit 66
fi
mkdir -p /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
chown 0:0 /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
chmod 700 /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
if [ ! -f /data/local/tmp/aemu-frida/"$1"/aemu-fs ] || [ ! -x /data/local/tmp/aemu-frida/"$1"/aemu-fs ]; then
  echo 'error missing'; exit 67
fi
# A live server of ours keeps its pid file: stop it first.
{ head -c 32 /data/local/tmp/aemu-frida/run/fs.pid 2>/dev/null | tr -cd 0-9; echo ' none'; } | xargs sh -c '
case "$1" in ""|*[!0-9]*) exit 0;; esac
kill -0 "$1" 2>/dev/null || exit 0
head -c 4096 "/proc/$1/cmdline" 2>/dev/null | tr "\000" "\n" | head -n 1 | grep -qx "/data/local/tmp/aemu-frida/[0-9.]*/aemu-fs" || exit 0
exit 1
' sh || { echo 'error running'; exit 69; }
rm -f /data/local/tmp/aemu-frida/run/fs.pid
# Not -D: frida-server would fork, and $! would no longer be its pid.
# nohup execs the server, so $! is the pid of the server itself.
{ head -n 1 | tr -cd 0-9a-f; echo; } | xargs sh -c '
case "$3" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *) echo "error arguments"; exit 64;;
esac
nohup /data/local/tmp/aemu-frida/"$1"/aemu-fs -l 127.0.0.1:"$2" --token "$3" -d /data/local/tmp/aemu-frida/srv </dev/null >/dev/null 2>&1 &
# Without its pid file the server could never be stopped: end it at once.
echo $! > /data/local/tmp/aemu-frida/run/fs.pid || { kill -9 "$!" 2>/dev/null; echo "error pid"; exit 68; }
echo "started $!"
' sh "$1" "$2" || exit 70
