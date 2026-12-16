# shellcheck shell=sh
m="${1:-}"; src="${2:-}"; dst="${3:-}"; want="${4:-}"
if [ $# -ge 4 ]; then shift 4; else set --; fi
changed=0; have=0; RR=""
end() { printf '%s' "$m"; exit "$1"; }
fail() {
  if [ "$changed" = 1 ]; then printf 'ok changed\n'; fi
  printf 'fail %s\n' "$2"; end "$1"
}
step() {
  _sc=$1; _sn=$2; shift 2
  if "$@" >/dev/null 2>&1; then printf 'ok %s\n' "$_sn"; else fail "$_sc" "$_sn"; fi
}
hex64() {
  case "$1" in ""|*[!0-9a-f]*) return 1;; esac
  [ ${#1} -eq 64 ]
}
args_ok() {
  [ -n "$m" ] || return 1
  if [ "$src" = - ]; then
    [ "$dst" = - ] && [ "$want" = - ] || return 1
  else
    valid "$src" && valid "$dst" && hex64 "$want" || return 1
  fi
  [ $(($# % 2)) -eq 0 ] || return 1
  while [ $# -gt 0 ]; do
    valid "$1" && hex64 "$2" || return 1
    [ "$1" != "$dst" ] || return 1
    shift 2
  done
}
is_root() { [ "$(id -u)" = 0 ]; }
real_root() {
  [ -n "$R" ] || return 0
  RR=$(cd -P -- "$R" && pwd -P)
}
in_parent() {
  real_root || return 1
  cd -P -- "$UP" || return 1
  [ "$(pwd -P)" = "$RR/data/misc/user/0" ]
}
in_store() {
  if [ ! -e ./cacerts-added ] && [ ! -L ./cacerts-added ]; then
    mkdir ./cacerts-added || return 1
    { chown system:system ./cacerts-added && chmod 755 ./cacerts-added; } || return 1
  fi
  { [ -d ./cacerts-added ] && [ ! -L ./cacerts-added ]; } || return 1
  cd -P -- ./cacerts-added || return 1
  [ "$(pwd -P)" = "$RR/data/misc/user/0/cacerts-added" ]
}
remove_ours() {
  while [ $# -gt 0 ]; do
    if [ -f "./$1" ] && [ ! -L "./$1" ] && [ "$(sha "./$1")" = "$2" ]; then
      rm -f "./$1" || return 1
      if [ -e "./$1" ] || [ -L "./$1" ]; then return 1; fi
      changed=1
    fi
    shift 2
  done
}
staged_ok() {
  { [ -d "$S" ] && [ ! -L "$S" ]; } || return 1
  [ "$(stat -c '%u %a' "$S")" = "0 700" ] || return 1
  { [ -f "$S/$src" ] && [ ! -L "$S/$src" ]; } || return 1
  [ "$(sha "$S/$src")" = "$want" ]
}
name_ok() {
  if [ -e "./$dst" ] || [ -L "./$dst" ]; then
    { [ -f "./$dst" ] && [ ! -L "./$dst" ]; } || return 1
    [ "$(sha "./$dst")" = "$want" ] || return 1
    have=1
  fi
  return 0
}
write_copy() {
  [ "$have" = 1 ] && return 0
  _t="./.$dst.new"
  rm -f "$_t" || return 1
  if [ -e "$_t" ] || [ -L "$_t" ]; then return 1; fi
  if cp "$S/$src" "$_t" && chown system:system "$_t" && chmod 644 "$_t" \
    && [ "$(sha "$_t")" = "$want" ] && mv -f "$_t" "./$dst"; then
    changed=1
    return 0
  fi
  rm -f "$_t"
  return 1
}
copy_ok() {
  { [ -f "./$dst" ] && [ ! -L "./$dst" ]; } || return 1
  [ "$(sha "./$dst")" = "$want" ]
}
label() {
  [ "$have" = 1 ] && return 0
  restorecon "$U" "$U/$dst"
}
step 64 "check user arguments" args_ok "$@"
step 65 "check root" is_root
step 66 "enter user folder" in_parent
if [ "$src" = - ] && [ ! -e ./cacerts-added ] && [ ! -L ./cacerts-added ]; then
  printf 'done\n'; end 0
fi
step 67 "enter user store" in_store
step 68 "remove user copies" remove_ours "$@"
if [ "$src" != - ]; then
  step 69 "check staged copy" staged_ok
  step 70 "check user name" name_ok
  step 71 "write user copy" write_copy
  step 72 "check user copy" copy_ok
  step 73 "set user labels" label
fi
if [ "$changed" = 1 ]; then printf 'ok changed\n'; fi
printf 'done\n'
end 0
