# shellcheck shell=sh
# aemu-frida run list
# Lists the runs that left files in run/: one "run <id>" line per id with an
# <id>.pid or <id>.js file (at most 64), then "end". No values.
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/run ]; then
  echo 'error folder'; exit 66
fi
find /data/local/tmp/aemu-frida/run -maxdepth 1 -type f 2>/dev/null | sed 's#.*/##' | grep -xE '[1-9][0-9]{0,18}[.](pid|js)' | sed 's/[.].*//' | sort -u | head -n 64 | sed 's/^/run /'
echo end
