#!/bin/bash
# 在 macOS 上编译授权模块，产物直接命名为 CCCoreLicense.dylib
# 用法: ./build.sh [输出路径]
set -e
cd "$(dirname "$0")"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
OUT=${1:-../build/CCCoreLicense.dylib}
mkdir -p "$(dirname "$OUT")"

xcrun -sdk iphoneos clang -dynamiclib \
  -target arm64e-apple-ios17.0 \
  -isysroot "$SDK" \
  -fobjc-arc -O2 \
  -fvisibility=hidden \
  -framework Foundation -framework UIKit -framework Security \
  -install_name @executable_path/CCCoreLicense.dylib \
  MyGate.m -o "$OUT"

echo "[+] built: $OUT"
xcrun -sdk iphoneos size "$OUT" 2>/dev/null || true
