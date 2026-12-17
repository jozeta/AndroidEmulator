# shellcheck shell=sh
# Starts aemu-fs (frida-server) as root on the device's 127.0.0.1 with a token.
# $1 version, $2 port, $3 token (32 lower-hex digits). Every value arrives as
# a positional argument; this text never changes. Prints "started <pid>".
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
case "$2" in ''|0*|*[!0-9]*) echo 'error arguments'; exit 64;; esac
case "$3" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *) echo 'error arguments'; exit 64;;
esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ] || [ -L /data/local/tmp/aemu-frida/srv ]; then
  echo 'error folder'; exit 66
fi
mkdir -p /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
chmod 700 /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
if [ ! -f /data/local/tmp/aemu-frida/"$1"/aemu-fs ] || [ ! -x /data/local/tmp/aemu-frida/"$1"/aemu-fs ]; then
  echo 'error missing'; exit 67
fi
rm -f /data/local/tmp/aemu-frida/run/fs.pid
# Not -D: frida-server would fork, and $! would no longer be its pid.
# nohup execs the server, so $! is the pid of the server itself.
nohup /data/local/tmp/aemu-frida/"$1"/aemu-fs -l 127.0.0.1:"$2" --token "$3" -d /data/local/tmp/aemu-frida/srv </dev/null >/dev/null 2>&1 &
echo $! > /data/local/tmp/aemu-frida/run/fs.pid || { echo 'error pid'; exit 68; }
echo "started $!"
