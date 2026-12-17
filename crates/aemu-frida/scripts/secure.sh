# shellcheck shell=sh
# aemu-frida secure folders
# Makes the app's Frida folders root's own, before and after a push. $1
# version. Creates /data/local/tmp/aemu-frida and its <version>, run and srv
# folders; refuses links; makes each of them, and aemu-fs and aemu-fi in
# <version> where present, owned by 0:0 with mode 0700; then checks that with
# stat. Prints "ok", or "error <what>" and exits non-zero. (adb push creates
# missing folders as the shell user, who could swap run/ later.)
case "$1" in ''|.*|*[!0-9.]*) echo 'error arguments'; exit 64;; esac
id -u | grep -qx 0 || { echo 'error root'; exit 65; }
if [ -L /data/local/tmp/aemu-frida ] || [ -L /data/local/tmp/aemu-frida/"$1" ] || [ -L /data/local/tmp/aemu-frida/run ] || [ -L /data/local/tmp/aemu-frida/srv ]; then
  echo 'error folder'; exit 66
fi
mkdir -p /data/local/tmp/aemu-frida/"$1" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
chown 0:0 /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/"$1" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
chmod 700 /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/"$1" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv || { echo 'error folder'; exit 66; }
if [ -L /data/local/tmp/aemu-frida/"$1"/aemu-fs ] || [ -L /data/local/tmp/aemu-frida/"$1"/aemu-fi ]; then
  echo 'error file'; exit 67
fi
if [ -e /data/local/tmp/aemu-frida/"$1"/aemu-fs ]; then
  { [ -f /data/local/tmp/aemu-frida/"$1"/aemu-fs ] && chown 0:0 /data/local/tmp/aemu-frida/"$1"/aemu-fs && chmod 700 /data/local/tmp/aemu-frida/"$1"/aemu-fs; } || { echo 'error file'; exit 67; }
  stat -c '%u %a' /data/local/tmp/aemu-frida/"$1"/aemu-fs 2>/dev/null | grep -qx '0 700' || { echo 'error owner'; exit 68; }
fi
if [ -e /data/local/tmp/aemu-frida/"$1"/aemu-fi ]; then
  { [ -f /data/local/tmp/aemu-frida/"$1"/aemu-fi ] && chown 0:0 /data/local/tmp/aemu-frida/"$1"/aemu-fi && chmod 700 /data/local/tmp/aemu-frida/"$1"/aemu-fi; } || { echo 'error file'; exit 67; }
  stat -c '%u %a' /data/local/tmp/aemu-frida/"$1"/aemu-fi 2>/dev/null | grep -qx '0 700' || { echo 'error owner'; exit 68; }
fi
stat -c '%u %a' /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/"$1" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv 2>/dev/null | grep -cx '0 700' | grep -qx 4 || { echo 'error owner'; exit 68; }
echo ok
