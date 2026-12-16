# shellcheck shell=sh disable=SC2034
set -u
R=""
if [ "$0" = sh-test ]; then R="${AEMU_ROOT:-}"; fi
P="$R/data/local/tmp/aemu-ca"
S="$R/dev/aemu-ca"
SYS="$R/system/etc/security/cacerts"
APEX="$R/apex/com.android.conscrypt/cacerts"
MI="$R/proc/self/mountinfo"
UP="$R/data/misc/user/0"
U="$UP/cacerts-added"
valid() {
  case "$1" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9]) return 0;;
  esac
  return 1
}
num() {
  case "$1" in ""|*[!0-9]*) return 1;; esac
  return 0
}
sha() {
  _h=$(sha256sum "$1" 2>/dev/null) || return 1
  _h=${_h%% *}
  case "$_h" in ""|*[!0-9a-f]*) return 1;; esac
  [ ${#_h} -eq 64 ] || return 1
  printf '%s' "$_h"
}
tdev() {
  _r=""
  if [ -r "$1" ]; then
    while read -r _i _p _d _o _m _x; do
      [ "$_m" = "$2" ] || continue
      _f=${_x#* - }; _f=${_f%% *}
      if [ "$_f" = tmpfs ]; then _r=$_d; else _r=""; fi
    done < "$1"
  fi
  printf '%s' "$_r"
}
