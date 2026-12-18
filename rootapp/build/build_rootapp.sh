#!/bin/bash
# 构建 rootapp（com.ksuadapt.rootapp）。
#
# 依赖：JDK 17（javac/keytool）、Android SDK build-tools 35.0.0
#       （d8 / aapt2 / zipalign / apksigner）、platforms/android-35/android.jar、python。
#
#   JDK_HOME=/path/to/jdk-17 ANDROID_SDK_ROOT=/path/to/sdk ./build/build_rootapp.sh
#   （或者把 JDK、SDK 加进 PATH / 用默认的 $HOME/Android/Sdk）
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JDK="${JDK_HOME:-${JAVA_HOME:-}}"
[ -n "$JDK" ] || { echo "set JDK_HOME (need javac 17)"; exit 1; }
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BT="${BUILD_TOOLS:-$SDK/build-tools/35.0.0}"
AJ="${ANDROID_JAR:-$SDK/platforms/android-35/android.jar}"
case "$(uname -s)" in
  *MINGW*|*MSYS*|*CYGWIN*) EXE=.exe; BAT=.bat ;;
  *) EXE=; BAT= ;;
esac
LIBJARS="libs/api-13.1.0/classes.jar;libs/shared-13.1.0/classes.jar;libs/aidl-13.1.0/classes.jar;libs/provider-13.1.0/classes.jar;libs/annotation-1.3.0.jar"
wpath(){ if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

cd "$ROOT"
rm -rf build/out && mkdir -p build/out/classes build/out/dex
echo "== javac"
"$JDK/bin/javac$EXE" --release 8 -encoding UTF-8 -cp "$AJ;$LIBJARS" -d build/out/classes $(find app/src -name "*.java")
echo "== d8"
"$BT/d8$BAT" --min-api 29 --lib "$AJ" --output build/out/dex \
  $(find build/out/classes -name "*.class") \
  libs/api-13.1.0/classes.jar libs/shared-13.1.0/classes.jar libs/aidl-13.1.0/classes.jar libs/provider-13.1.0/classes.jar 2>&1 | tail -3
echo "== link"
"$BT/aapt2$EXE" link -o build/out/unsigned.apk --manifest app/AndroidManifest.xml -I "$AJ" \
  -A app/assets --min-sdk-version 29 --target-sdk-version 31 2>&1 | tail -3
python build/add_dex.py "$(wpath "$ROOT/build/out/unsigned.apk")" "$(wpath "$ROOT/build/out/dex/classes.dex")"
"$BT/zipalign$EXE" -f 4 build/out/unsigned.apk build/out/aligned.apk >/dev/null
if [ ! -f build/ksuadapt.keystore ]; then
  "$JDK/bin/keytool$EXE" -genkeypair -keystore build/ksuadapt.keystore -storepass android -keypass android \
    -alias ksuadapt -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=KsuAdapt" 2>/dev/null
fi
"$BT/apksigner$BAT" sign --ks build/ksuadapt.keystore --ks-pass pass:android --key-pass pass:android \
  --out build/out/ksuadapt_rootapp.apk build/out/aligned.apk 2>&1 | tail -2
"$BT/apksigner$BAT" verify --print-certs build/out/ksuadapt_rootapp.apk 2>&1 | head -3
ls -la build/out/ksuadapt_rootapp.apk
