#!/system/bin/sh
# Start the Shizuku server as root from the BakaSU root shell (su = uid 0, domain u:r:shell:s0).
#
# Usage (on the device, after TimerRoot + BakaSU ko are loaded):
#   adb shell 'touch /data/local/tmp/shizuku.log; chmod 666 /data/local/tmp/shizuku.log'
#   adb shell 'printf "sh /data/local/tmp/start_shizuku.sh\nexit\n" | /data/local/tmp/ksud_bakasu debug su'
#
# Why the pre-created log: the root shell has no dac_override in SELinux, and
# /data/local/tmp is owned by shell:shell (mode 771), so uid 0 cannot create
# files there.  The file has to be created by the normal adb shell (uid 2000)
# and made world-writable first.
PKG=moe.shizuku.privileged.api
APK="$1"
if [ -z "$APK" ]; then
  APK=$(pm path "$PKG" 2>/dev/null | head -n 1 | sed 's/^package://' | tr -d '\r')
fi
ST=/data/local/tmp/libshizuku.so          # extracted lib/arm64/libshizuku.so of Shizuku APK
LOG=/data/local/tmp/shizuku.log

if [ -z "$APK" ] || [ ! -f "$APK" ]; then
  echo "shizuku: apk not found: $APK" >&2
  exit 1
fi
echo "[*] apk=$APK"
echo "[*] starter=$ST"
if [ ! -w "$LOG" ]; then
  echo "shizuku: $LOG is not writable by this shell; create it from adb shell first:" >&2
  echo "    adb shell 'touch $LOG; chmod 666 $LOG'" >&2
  exit 1
fi

("$ST" --apk="$APK" > "$LOG" 2>&1 &)
sleep 4
echo "== starter log =="
cat "$LOG"
echo "== process =="
pid=$(pidof shizuku_server 2>/dev/null)
echo "shizuku_server pid=$pid"
if [ -n "$pid" ]; then
  grep -E '^Uid|^Gid|^Seccomp|^CapEff' "/proc/$pid/status" 2>/dev/null
  echo "domain: $(cat /proc/$pid/attr/current 2>/dev/null)"
fi
