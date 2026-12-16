# shellcheck shell=sh
m="${1:-}"
if [ $# -ge 1 ]; then shift; fi
for _w; do valid "$_w" || { printf 'error arguments\n%s' "$m"; exit 64; }; done
[ "$(id -u)" = 0 ] || { printf 'error root\n%s' "$m"; exit 65; }
STORE=$SYS
if [ -d "$APEX" ]; then STORE=$APEX; fi
if [ -n "$(tdev "$MI" "$SYS")" ]; then echo "tmpfs yes"; else echo "tmpfs no"; fi
check="$*"
if [ -f "$D/ours" ] && [ ! -L "$D/ours" ]; then
  while read -r _o; do
    valid "$_o" || continue
    echo "ours $_o"
    case " $check " in *" $_o "*) ;; *) check="$check $_o";; esac
  done < "$D/ours"
fi
for _f in "$STORE"/*; do _n=${_f##*/}; valid "$_n" && echo "system $_n"; done
z=""
for _p in $(pidof zygote64 2>/dev/null) $(pidof zygote 2>/dev/null); do
  if num "$_p"; then z=$_p; break; fi
done
ZS=""
if [ -n "$z" ]; then ZS="$R/proc/$z/root${STORE#"$R"}"; fi
for _n in $check; do
  { [ -f "$D/$_n" ] && [ ! -L "$D/$_n" ]; } || continue
  if cmp -s "$STORE/$_n" "$D/$_n"; then echo "same $_n"; fi
  if [ -n "$ZS" ] && cmp -s "$ZS/$_n" "$D/$_n"; then echo "zygote $_n"; fi
done
for _f in "$R/data/misc/user/0/cacerts-added"/*; do _n=${_f##*/}; valid "$_n" && echo "user $_n"; done
printf 'end\n%s' "$m"
