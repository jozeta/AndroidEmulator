# shellcheck shell=sh
mode="${1:-}"; m="${2:-}"
if [ $# -ge 2 ]; then shift 2; else set --; fi
PAIRS="$*"; names=""
fresh=0; sdev=""; BO=--bind; kids=""; SRC=$SYS; CTX=""; CTXOPT=""
OURS="$S/ours"; B="$S/base"
end() { printf '%s' "$m"; exit "$1"; }
fail() {
  printf 'fail %s\n' "$2"
  if [ "$fresh" = 1 ]; then
    umount "$SYS" >/dev/null 2>&1 || printf 'fail roll back\n'
  fi
  end "$1"
}
step() {
  _sc=$1; _sn=$2; shift 2
  if "$@" >/dev/null 2>&1; then printf 'ok %s\n' "$_sn"; else fail "$_sc" "$_sn"; fi
}
in_list() { _x=$1; shift; for _y; do [ "$_x" = "$_y" ] && return 0; done; return 1; }
args_ok() {
  case "$mode" in classic|bind|rbind) ;; *) return 1;; esac
  [ -n "$m" ] || return 1
  [ $(($# % 2)) -eq 0 ] || return 1
  while [ $# -gt 0 ]; do
    valid "$1" || return 1
    # shellcheck disable=SC2086
    in_list "$1" $names && return 1
    case "$2" in ""|*[!0-9a-f]*) return 1;; esac
    [ ${#2} -eq 64 ] || return 1
    names="$names $1"
    shift 2
  done
}
want_sha() {
  _n=$1
  # shellcheck disable=SC2086
  set -- $PAIRS
  while [ $# -gt 1 ]; do
    if [ "$1" = "$_n" ]; then printf '%s' "$2"; return 0; fi
    shift 2
  done
  return 1
}
is_root() { [ "$(id -u)" = 0 ]; }
staging() {
  [ ! -L "$S" ] || return 1
  if [ -e "$S" ]; then
    [ -d "$S" ] || return 1
  else
    mkdir "$S" || return 1
    { chown 0:0 "$S" && chmod 700 "$S"; } || return 1
  fi
  [ ! -L "$S" ] && [ "$(stat -c '%u %a' "$S")" = "0 700" ]
}
in_pushed() {
  cd / || return 1
  [ ! -L "$P" ] || return 1
  [ -e "$P" ] || return 2
  [ -d "$P" ] || return 1
  _pp=$(cd -P -- "${P%/*}" && pwd -P) || return 1
  cd -P -- "$P" || return 1
  [ "$(pwd -P)" = "$_pp/${P##*/}" ]
}
stage() {
  in_pushed; _st=$?
  [ "$_st" -eq 1 ] && return 1
  for _w in $names; do
    if [ "$_st" -eq 0 ] && { [ -e "./$_w" ] || [ -L "./$_w" ]; }; then
      { [ -f "./$_w" ] && [ ! -L "./$_w" ]; } || return 1
      { cp "./$_w" "$S/.$_w.new" && chmod 600 "$S/.$_w.new" && mv -f "$S/.$_w.new" "$S/$_w"; } || return 1
    fi
    [ -f "$S/$_w" ] || return 1
  done
  cd /
}
staged_ok() {
  for _w in $names; do
    [ "$(sha "$S/$_w")" = "$(want_sha "$_w")" ] || { rm -f "$S/$_w"; return 1; }
  done
}
unpush() {
  in_pushed; _st=$?
  [ "$_st" -eq 2 ] && return 0
  [ "$_st" -eq 0 ] || return 1
  for _w in $names; do rm -f "./$_w" || return 1; done
  cd /
}
read_label() {
  _l=$(stat -c %C "$SRC" 2>/dev/null) || _l=""
  _t=${_l#u:object_r:}; _t=${_t%:s0}
  case "$_l" in
    u:object_r:*:s0) case "$_t" in ""|*[!a-z0-9_]*) _l="";; esac;;
    *) _l="";;
  esac
  if [ -n "$_l" ]; then
    CTX=$_l; CTXOPT=",context=$_l"
  elif [ "$mode" = classic ]; then
    CTX=u:object_r:system_file:s0
  else
    CTX=u:object_r:system_security_cacerts_file:s0
  fi
}
mount_tmpfs() {
  _mo=nosuid,nodev,noexec,mode=0755,uid=0,gid=0
  mount -t tmpfs -o "$_mo$CTXOPT" tmpfs "$SYS" && return 0
  [ -n "$CTXOPT" ] || return 1
  CTXOPT=""
  mount -t tmpfs -o "$_mo" tmpfs "$SYS"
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
  for _w in $names; do
    if [ -e "$SYS/$_w" ] || [ -L "$SYS/$_w" ]; then
      # shellcheck disable=SC2086
      in_list "$_w" $old || cmp -s "$S/$_w" "$SYS/$_w" || return 1
    fi
  done
}
remove_old() {
  for _v in $old; do
    # shellcheck disable=SC2086
    in_list "$_v" $names || { rm -f "$SYS/$_v" "$S/$_v" || return 1; }
  done
}
copy_new() {
  for _w in $names; do
    { cp "$S/$_w" "$SYS/.$_w.new" && mv -f "$SYS/.$_w.new" "$SYS/$_w"; } || return 1
  done
}
copied_ok() {
  for _w in $names; do
    [ "$(sha "$SYS/$_w")" = "$(want_sha "$_w")" ] || { rm -f "$SYS/$_w"; return 1; }
  done
}
all_labelled() {
  _ls=$(stat -c %C "$SYS" "$SYS"/* 2>/dev/null) || return 1
  [ -n "$_ls" ] || return 1
  for _l in $_ls; do [ "$_l" = "$CTX" ] || return 1; done
}
labels() {
  { chown 0:0 "$SYS" "$SYS"/* && chmod 755 "$SYS" && chmod 644 "$SYS"/*; } || return 1
  all_labelled && return 0
  chcon "$CTX" "$SYS" "$SYS"/* || return 1
  all_labelled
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
bind_one() {
  bind_ns "$1" && return 0
  [ -d "$R/proc/$1" ] && return 1
  return 0
}
bind_kids() {
  for _q; do
    num "$_q" || continue
    bind_one "$_q" || return 1
    _nm=$(tr '\000' '\n' < "$R/proc/$_q/cmdline" 2>/dev/null | head -n 1)
    case "$_nm" in
      *_zygote)
        for _g in $(ps -o PID= -P "$_q" 2>/dev/null); do
          num "$_g" || continue
          bind_one "$_g" || return 1
        done;;
    esac
  done
  return 0
}
step 64 "check arguments" args_ok "$@"
step 65 "check root" is_root
step 66 "prepare staging" staging
step 67 "stage certificates" stage
step 68 "check staged hashes" staged_ok
step 69 "remove pushed copies" unpush
if [ "$mode" != classic ]; then
  step 70 "check nsenter" command -v nsenter
  step 71 "check conscrypt" test -d "$APEX"
  SRC=$APEX
  if [ "$mode" = rbind ]; then BO=--rbind; fi
fi
old=""
if [ -f "$OURS" ] && [ ! -L "$OURS" ]; then
  while read -r _o; do valid "$_o" && old="$old $_o"; done < "$OURS"
fi
sdev=$(tdev "$MI" "$SYS")
if [ -z "$sdev" ] && [ -z "$names" ]; then printf 'done\n'; end 0; fi
step 72 "read label" read_label
if [ -z "$sdev" ]; then
  if [ "$mode" != classic ]; then
    step 73 "unmount stale copy" unstale_here
  fi
  step 74 "copy system certificates" seed_copy
  step 75 "mount tmpfs" mount_tmpfs
  fresh=1
  step 76 "restore system certificates" seed_restore
  sdev=$(tdev "$MI" "$SYS")
  step 77 "check tmpfs" test -n "$sdev"
  old=""
fi
step 78 "check free names" names_free
# shellcheck disable=SC2086
step 79 "update list" write_list $old $names
step 80 "remove old certificates" remove_old
step 81 "copy certificates" copy_new
step 82 "check copied hashes" copied_ok
step 83 "set labels" labels
fresh=0
# shellcheck disable=SC2086
step 84 "write list" write_list $names
if [ "$mode" != classic ]; then
  step 85 "bind shell" bind_here
  zs=0
  for z in zygote zygote64; do
    zc=86; [ "$z" = zygote64 ] && zc=87
    for p in $(pidof "$z" 2>/dev/null); do
      num "$p" || continue
      zs=1
      step "$zc" "bind $z" bind_ns "$p"
      kids="$kids $(ps -o PID= -P "$p" 2>/dev/null)"
    done
  done
  step 88 "find zygote" test "$zs" = 1
  # shellcheck disable=SC2086
  step 89 "bind apps" bind_kids $kids
fi
printf 'done\n'
end 0
