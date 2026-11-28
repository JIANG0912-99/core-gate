#!/bin/bash
set -euo pipefail
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
cd "$(dirname "$0")/clearsword"

rm -rf ../Payload ../clearsword.ipa
xcrun --sdk iphoneos clang -arch arm64e \
  -miphoneos-version-min=17.0 -fobjc-arc -O2 \
  -I. \
  -framework Foundation -framework UIKit -framework IOSurface -framework IOKit \
  -Wno-availability -Wno-deprecated-declarations \
  main.m AppDelegate.m \
  poc.c free_thread.c krw.c phys_oob.c socket.c surface.c utils.c kmem.c \
  -o ../clearsword_bin

cd ..
mkdir -p Payload/clearsword.app
cp clearsword_bin Payload/clearsword.app/clearsword
cp clearsword/Info.plist Payload/clearsword.app/Info.plist
zip -qr clearsword.ipa Payload/
rm -rf Payload
ls -la clearsword.ipa
