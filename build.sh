#!/bin/bash
set -e
# 编译 DsExploit.dylib
xcrun --sdk iphoneos clang -dynamiclib -arch arm64e \
  -miphoneos-version-min=17.0 -fobjc-arc -O2 \
  -framework Foundation -framework IOSurface -framework IOKit -framework CoreServices \
  -Wno-availability -undefined dynamic_lookup \
  -install_name @executable_path/DsExploit.dylib \
  DsExploit.m -o DsExploit.dylib
echo "dylib done"; file DsExploit.dylib

# 编译 App
xcrun --sdk iphoneos clang -arch arm64e \
  -miphoneos-version-min=17.0 -fobjc-arc \
  -framework UIKit -framework Foundation \
  main.m AppDelegate.m -o DsTest
echo "app done"

# 打包 IPA
rm -rf Payload out
mkdir -p Payload/DsTest.app
cp DsTest Payload/DsTest.app/
cp DsExploit.dylib Payload/DsTest.app/
cp Info.plist Payload/DsTest.app/
zip -qr DsTest.ipa Payload/
mkdir -p out
cp DsTest.ipa out/
cp DsExploit.dylib out/
ls -la out/
