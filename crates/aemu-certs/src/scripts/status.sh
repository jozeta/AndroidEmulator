# shellcheck shell=sh
m="${1:-}"
if [ $# -ge 1 ]; then shift; fi
for _w; do valid "$_w" || { printf 'error arguments\n%s' "$m"; exit 64; }; done
[ "$(id -u)" = 0 ] || { printf 'error root\n%s' "$m"; exit 65; }
STORE=$SYS
if [ -d "$APEX" ]; then STORE=$APEX; fi
if [ -n "$(tdev "$MI" "$SYS")" ]; then echo "tmpfs yes"; else echo "tmpfs no"; fi
check="$*"
if [ ! -L "$S" ] && [ -f "$S/ours" ] && [ ! -L "$S/ours" ]; then
  while read -r _o; do
    valid "$_o" || continue
    echo "ours $_o"
    case " $check " in *" $_o "*) ;; *) check="$check $_o";; esac
  done < "$S/ours"
fi
for _f in "$STORE"/*; do _n=${_f##*/}; valid "$_n" && echo "system $_n"; done
z=""
for _p in $(pidof zygote64 2>/dev/null) $(pidof zygote 2>/dev/null); do
  if num "$_p"; then z=$_p; break; fi
done
ZS=""
if [ -n "$z" ]; then ZS="$R/proc/$z/root${STORE#"$R"}"; fi
for _n in $check; do
  if [ -f "$STORE/$_n" ] && _h=$(sha "$STORE/$_n"); then echo "sha $_n $_h"; fi
  if [ -n "$ZS" ] && [ -f "$ZS/$_n" ] && _h=$(sha "$ZS/$_n"); then echo "zsha $_n $_h"; fi
done
for _f in "$U"/*; do
  _n=${_f##*/}
  valid "$_n" || continue
  echo "user $_n"
  if [ -f "$_f" ] && [ ! -L "$_f" ] && _h=$(sha "$_f"); then echo "usha $_n $_h"; fi
done
printf 'end\n%s' "$m"
