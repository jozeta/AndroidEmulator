# shellcheck shell=sh
# aemu-frida run script remove
# Removes one run's script file, and only that: for a run whose stop found its
# pid file naming another process (run_stop.sh then leaves both files). The
# pid file stays, so the clean-up at the next device start can still find the
# run. $1 run id. Prints "ok", or "error <what>" and exits non-zero.
case "$1" in ''|*[!0-9]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ]; then
  echo 'error folder'; exit 66
fi
rm -f /data/local/tmp/aemu-frida/run/"$1".js || { echo 'error file'; exit 67; }
echo ok
