# shellcheck shell=sh
# aemu-frida run script secure
# Makes one run's pushed script root's own with mode 0600 and checks it, after
# the push and before the run. $1 run id. Refuses links, a missing file and
# folders that aren't root's 0700. Prints "ok", or "error <what>" and exits
# non-zero.
case "$1" in ''|*[!0-9]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ]; then
  echo 'error folder'; exit 66
fi
stat -c '%u %a' /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/run 2>/dev/null | grep -cx '0 700' | grep -qx 2 || { echo 'error owner'; exit 68; }
if [ -L /data/local/tmp/aemu-frida/run/"$1".js ] || [ ! -f /data/local/tmp/aemu-frida/run/"$1".js ]; then
  echo 'error file'; exit 67
fi
{ chown 0:0 /data/local/tmp/aemu-frida/run/"$1".js && chmod 600 /data/local/tmp/aemu-frida/run/"$1".js; } || { echo 'error file'; exit 67; }
stat -c '%u %a' /data/local/tmp/aemu-frida/run/"$1".js 2>/dev/null | grep -qx '0 600' || { echo 'error owner'; exit 68; }
echo ok
