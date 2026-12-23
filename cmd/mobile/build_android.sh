#!/bin/bash
# Compila libxionia.so (c-shared, GOLANG + NDK clang) para 3 ABIs.
# Requiere: ANDROID_NDK_HOME apuntando al NDK.
# Uso (desde donde sea): ./cmd/mobile/build_android.sh
set -e

if [ -z "$ANDROID_NDK_HOME" ]; then
  echo "ERROR: definí ANDROID_NDK_HOME."
  echo "Ejemplo: export ANDROID_NDK_HOME=\$HOME/Android/Sdk/ndk/26.3.11579264"
  exit 1
fi

cd "$(dirname "$0")/../.."   # raíz del repo

TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=24
OUT_BASE="android/jniLibs"

mkdir -p "$OUT_BASE/arm64-v8a" "$OUT_BASE/armeabi-v7a" "$OUT_BASE/x86_64"

# -checklinkname=0: anet (adentro de pion) lo exige. -X: BuildType.
LDFLAGS="-X main.BuildType=release -checklinkname=0 -s -w"

echo "== arm64-v8a =="
CGO_ENABLED=1 GOOS=android GOARCH=arm64 \
  CC="$TOOLCHAIN/aarch64-linux-android${API}-clang" \
  go build -trimpath -buildmode=c-shared -ldflags "$LDFLAGS" -o "$OUT_BASE/arm64-v8a/libxionia.so" ./cmd/mobile

echo "== armeabi-v7a =="
CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 \
  CC="$TOOLCHAIN/armv7a-linux-androideabi${API}-clang" \
  go build -trimpath -buildmode=c-shared -ldflags "$LDFLAGS" -o "$OUT_BASE/armeabi-v7a/libxionia.so" ./cmd/mobile

echo "== x86_64 (emulador) =="
CGO_ENABLED=1 GOOS=android GOARCH=amd64 \
  CC="$TOOLCHAIN/x86_64-linux-android${API}-clang" \
  go build -trimpath -buildmode=c-shared -ldflags "$LDFLAGS" -o "$OUT_BASE/x86_64/libxionia.so" ./cmd/mobile

echo ""
echo "Notario del ABI (arm64):"
nm -D "$OUT_BASE/arm64-v8a/libxionia.so" | awk '{print $NF}' | grep -v _cgoexp | grep Xionia | sort -u
