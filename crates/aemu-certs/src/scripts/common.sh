# shellcheck shell=sh disable=SC2034
set -u
R=""
if [ "$0" = sh-test ]; then R="${AEMU_ROOT:-}"; fi
D="$R/data/local/tmp/aemu-ca"
SYS="$R/system/etc/security/cacerts"
APEX="$R/apex/com.android.conscrypt/cacerts"
MI="$R/proc/self/mountinfo"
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
