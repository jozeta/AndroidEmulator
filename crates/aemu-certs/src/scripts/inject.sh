# shellcheck shell=sh
mode="${1:-}"; m="${2:-}"
if [ $# -ge 2 ]; then shift 2; else set --; fi
fresh=0; sdev=""; BO=--bind; kids=""; SRC=$SYS
OURS="$D/ours"; B="$D/base"; CTX=u:object_r:system_file:s0
end() { printf '%s' "$m"; exit "$1"; }
fail() {
  if [ "$fresh" = 1 ]; then umount "$SYS" >/dev/null 2>&1; fi
  printf 'fail %s\n' "$2"; end "$1"
}
step() {
  _c=$1; _n=$2; shift 2
  if "$@" >/dev/null 2>&1; then printf 'ok %s\n' "$_n"; else fail "$_c" "$_n"; fi
}
in_list() { _x=$1; shift; for _y; do [ "$_x" = "$_y" ] && return 0; done; return 1; }
args_ok() {
  case "$mode" in classic|bind|rbind) ;; *) return 1;; esac
  [ -n "$m" ] || return 1
  for _w; do valid "$_w" || return 1; done
}
is_root() { [ "$(id -u)" = 0 ]; }
certs_ok() {
  { [ -d "$D" ] && [ ! -L "$D" ]; } || return 1
  { chown root:root "$D" && chmod 700 "$D"; } || return 1
  for _w; do { [ -f "$D/$_w" ] && [ ! -L "$D/$_w" ] && [ -s "$D/$_w" ]; } || return 1; done
}
unstale_here() {
  _k=0
  while [ -n "$(tdev "$MI" "$APEX")" ]; do
    [ "$_k" -lt 5 ] || return 1
    umount -l "$APEX" || return 1
    _k=$((_k + 1))
  done
}
seed_copy() {
  { rm -rf "$B" && mkdir "$B" && chmod 700 "$B"; } || return 1
  cp -p "$SRC"/* "$B"/ || return 1
  [ -n "$(ls -A "$B")" ]
}
seed_restore() {
  cp -p "$B"/* "$SYS"/ || return 1
  for _f in "$B"/*; do cmp -s "$_f" "$SYS/${_f##*/}" || return 1; done
  rm -rf "$B"
}
write_list() {
  { for _w; do printf '%s\n' "$_w"; done; } > "$OURS.new" || return 1
  chmod 600 "$OURS.new" && mv -f "$OURS.new" "$OURS"
}
names_free() {
  for _w; do
    if [ -e "$SYS/$_w" ] || [ -L "$SYS/$_w" ]; then
      in_list "$_w" $old || cmp -s "$D/$_w" "$SYS/$_w" || return 1
    fi
  done
}
remove_old() {
  for _v in $old; do
    in_list "$_v" "$@" || rm -f "$SYS/$_v" || return 1
  done
}
copy_new() {
  for _w; do
    { cp "$D/$_w" "$SYS/.$_w.new" && mv -f "$SYS/.$_w.new" "$SYS/$_w"; } || return 1
  done
}
labels() {
  { chown root:root "$SYS" && chmod 755 "$SYS" && chcon "$CTX" "$SYS"; } || return 1
  chown root:root "$SYS"/* && chmod 644 "$SYS"/* && chcon "$CTX" "$SYS"/*
}
bind_here() {
  [ "$(tdev "$MI" "$APEX")" = "$sdev" ] && return 0
  unstale_here || return 1
  mount "$BO" "$SYS" "$APEX" || return 1
  [ "$(tdev "$MI" "$APEX")" = "$sdev" ]
}
bind_ns() {
  _mi="$R/proc/$1/mountinfo"; _ns="$R/proc/$1/ns/mnt"
  [ -r "$_mi" ] || return 1
  [ "$(tdev "$_mi" "$APEX")" = "$sdev" ] && return 0
  _k=0
  while [ -n "$(tdev "$_mi" "$APEX")" ]; do
    [ "$_k" -lt 5 ] || return 1
    nsenter --mount="$_ns" -- umount -l "$APEX" || return 1
    _k=$((_k + 1))
  done
  nsenter --mount="$_ns" -- mount "$BO" "$SYS" "$APEX" || return 1
  [ "$(tdev "$_mi" "$APEX")" = "$sdev" ]
}
bind_kids() {
  for _q; do
    num "$_q" || continue
    bind_ns "$_q" || { [ -d "$R/proc/$_q" ] && return 1; }
  done
  return 0
}
step 64 "check arguments" args_ok "$@"
step 65 "check root" is_root
step 66 "check certificates" certs_ok "$@"
if [ "$mode" != classic ]; then
  step 67 "check nsenter" command -v nsenter
  step 68 "check conscrypt" test -d "$APEX"
  if [ "$mode" = rbind ]; then BO=--rbind; fi
fi
old=""
if [ -f "$OURS" ] && [ ! -L "$OURS" ]; then
  while read -r _o; do valid "$_o" && old="$old $_o"; done < "$OURS"
fi
sdev=$(tdev "$MI" "$SYS")
if [ -z "$sdev" ] && [ $# -eq 0 ]; then printf 'done\n'; end 0; fi
if [ -z "$sdev" ]; then
  if [ "$mode" != classic ]; then
    SRC=$APEX
    step 69 "unmount stale copy" unstale_here
  fi
  step 70 "copy system certificates" seed_copy
  step 71 "mount tmpfs" mount -t tmpfs tmpfs "$SYS"
  fresh=1
  step 72 "restore system certificates" seed_restore
  sdev=$(tdev "$MI" "$SYS")
  step 73 "check tmpfs" test -n "$sdev"
  old=""
fi
step 74 "check free names" names_free "$@"
step 75 "update list" write_list $old "$@"
step 76 "remove old certificates" remove_old "$@"
step 77 "copy certificates" copy_new "$@"
step 78 "set labels" labels
fresh=0
step 79 "write list" write_list "$@"
if [ "$mode" != classic ]; then
  step 80 "bind shell" bind_here
  zs=0
  for z in zygote zygote64; do
    zc=81; [ "$z" = zygote64 ] && zc=82
    for p in $(pidof "$z" 2>/dev/null); do
      num "$p" || continue
      zs=1
      step "$zc" "bind $z" bind_ns "$p"
      kids="$kids $(ps -o PID= -P "$p" 2>/dev/null)"
    done
  done
  step 83 "find zygote" test "$zs" = 1
  step 84 "bind apps" bind_kids $kids
fi
printf 'done\n'
end 0
