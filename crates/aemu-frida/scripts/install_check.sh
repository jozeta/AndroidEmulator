# shellcheck shell=sh
# Checks one installed Frida binary. $1 version, $2 aemu-fs or aemu-fi.
# Prints "sha <sha256>" for a regular file (not a link), else "missing".
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
case "$2" in aemu-fs|aemu-fi) ;; *) echo 'error arguments'; exit 64;; esac
if [ -f /data/local/tmp/aemu-frida/"$1"/"$2" ] && [ ! -L /data/local/tmp/aemu-frida/"$1"/"$2" ] && [ ! -L /data/local/tmp/aemu-frida/"$1" ] && [ ! -L /data/local/tmp/aemu-frida ]; then
  printf 'sha '
  sha256sum /data/local/tmp/aemu-frida/"$1"/"$2" | cut -d ' ' -f 1
else
  echo missing
fi
