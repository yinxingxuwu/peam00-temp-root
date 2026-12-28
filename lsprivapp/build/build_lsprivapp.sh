#!/usr/bin/env bash
# 编译 LSPrivilege 临时根（lsprivapp）APK。相对路径，可以从仓库根或 lsprivapp 目录运行：
#
#   ./lsprivapp/build/build_lsprivapp.sh        # repo 根
#   ./build/build_lsprivapp.sh                 # lsprivapp/
#   OUT=/tmp/x.apk ./build/build_lsprivapp.sh
#
# 依赖：JDK 17+（javac / keytool）、Android SDK build-tools 35.0.0、platform android-35。
# 可用环境变量覆盖：
#   JDK=/path/to/jdk          （默认用 PATH 里的 javac / keytool）
#   ANDROID_HOME / ANDROID_SDK_ROOT=/path/to/android-sdk
#   BUILD_TOOLS_VERSION=35.0.0   PLATFORM=android-35
#   KEYSTORE=/path/to/keystore   （默认 build/ksuadapt.keystore，不进仓库；没有就自动生成）
#   VERSION=1.0                  （默认 1.0，输出 lsprivapp_<VERSION>.apk）
#   OUT=/path/to/lsprivapp_1.0.apk
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"          # lsprivapp/
cd "$ROOT"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) SEP=';' ;;
  *) SEP=':' ;;
esac

# --- pick tools ------------------------------------------------------------
pick_bin() { # pick_bin <dir> <name> [fallback command]
  local d="$1" n="$2" c
  if [ -n "$d" ]; then
    for c in "$d/$n" "$d/$n.exe" "$d/$n.bat"; do
      [ -f "$c" ] && { echo "$c"; return 0; }
    done
  fi
  command -v "$n" 2>/dev/null || return 1
}

JAVAC="$(pick_bin "${JDK:-}" javac)" || { echo "javac not found (set JDK=... or PATH)"; exit 1; }
KEYTOOL="$(pick_bin "${JDK:-}" keytool)" || KEYTOOL=""

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for c in "$HOME/AppData/Local/Android/Sdk" "${LOCALAPPDATA:-}/Android/Sdk" "$HOME/Android/Sdk"; do
    [ -d "$c" ] && { SDK="$c"; break; }
  done
fi
[ -n "$SDK" ] || { echo "Android SDK not found (set ANDROID_HOME=/path/to/sdk)"; exit 1; }
BT="$SDK/build-tools/${BUILD_TOOLS_VERSION:-35.0.0}"
AJ="$SDK/platforms/${PLATFORM:-android-35}/android.jar"

D8="$(pick_bin "$BT" d8)" || { echo "d8 not found under $BT"; exit 1; }
AAPT2="$(pick_bin "$BT" aapt2)" || { echo "aapt2 not found under $BT"; exit 1; }
APKSIGNER="$(pick_bin "$BT" apksigner)" || { echo "apksigner not found under $BT"; exit 1; }
ZIPALIGN="$(pick_bin "$BT" zipalign)" || { echo "zipalign not found under $BT"; exit 1; }
PYTHON="$(command -v python3 || command -v python)" || { echo "python not found"; exit 1; }

winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }

LIBJARS="libs/api-13.1.0/classes.jar${SEP}libs/shared-13.1.0/classes.jar${SEP}libs/aidl-13.1.0/classes.jar${SEP}libs/provider-13.1.0/classes.jar${SEP}libs/annotation-1.3.0.jar"

VERSION="${VERSION:-1.0}"
OUT="${OUT:-$ROOT/build/out/lsprivapp_${VERSION}.apk}"
KS="${KEYSTORE:-$ROOT/build/ksuadapt.keystore}"

rm -rf build/out && mkdir -p build/out/classes build/out/dex

echo "== javac"
"$JAVAC" --release 8 -encoding UTF-8 -cp "$AJ$SEP$LIBJARS" -d build/out/classes $(find app/src -name "*.java")

echo "== d8"
"$D8" --min-api 29 --lib "$AJ" --output build/out/dex \
  $(find build/out/classes -name "*.class") \
  libs/api-13.1.0/classes.jar libs/shared-13.1.0/classes.jar libs/aidl-13.1.0/classes.jar libs/provider-13.1.0/classes.jar 2>&1 | tail -3

echo "== link"
"$AAPT2" link -o build/out/unsigned.apk --manifest app/AndroidManifest.xml -I "$AJ" \
  -A app/assets --min-sdk-version 29 --target-sdk-version 31 2>&1 | tail -3
"$PYTHON" build/add_dex.py "$(winpath "$ROOT/build/out/unsigned.apk")" "$(winpath "$ROOT/build/out/dex/classes.dex")"
"$ZIPALIGN" -f 4 build/out/unsigned.apk build/out/aligned.apk >/dev/null

if [ ! -f "$KS" ]; then
  [ -n "$KEYTOOL" ] || { echo "keytool not found (set JDK=...)"; exit 1; }
  "$KEYTOOL" -genkeypair -keystore "$KS" -storepass android -keypass android -alias ksuadapt -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=KsuAdapt" 2>/dev/null
fi
mkdir -p "$(dirname "$OUT")"
"$APKSIGNER" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android --out "$OUT" build/out/aligned.apk 2>&1 | tail -2
"$APKSIGNER" verify --print-certs "$OUT" 2>&1 | head -3
ls -la "$OUT"
