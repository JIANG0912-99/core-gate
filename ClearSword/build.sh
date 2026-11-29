#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/clearsword"

rm -rf ../Payload ../clearsword.ipa ../clearsword_bin

xcrun --sdk iphoneos clang -arch arm64e \
  -miphoneos-version-min=17.0 -fobjc-arc -O2 \
  -I. \
  -framework Foundation -framework UIKit -framework IOSurface -framework IOKit \
  -Wno-availability -Wno-deprecated-declarations -Wno-unused-variable -Wno-unused-function \
  main.m AppDelegate.m xpf_bridge.m \
  poc.c free_thread.c krw.c phys_oob.c socket.c surface.c utils.c kmem.c \
  proc_walk.c smr.c vmmap.c \
  -o ../clearsword_bin

cd ..
mkdir -p Payload/clearsword.app
cp clearsword_bin Payload/clearsword.app/clearsword
cp clearsword/Info.plist Payload/clearsword.app/Info.plist
cp clearsword/libxpf.dylib Payload/clearsword.app/libxpf.dylib
cp clearsword/libgrabkernel2.dylib Payload/clearsword.app/libgrabkernel2.dylib
cp clearsword/kernelcache Payload/clearsword.app/kernelcache
zip -qr clearsword.ipa Payload/
rm -rf Payload
ls -la clearsword.ipa
