#!/bin/bash
set -e
xcrun --sdk iphoneos clang -dynamiclib -arch arm64e \
  -miphoneos-version-min=17.0 -fobjc-arc -O2 \
  -framework Foundation -framework IOSurface -framework IOKit -framework CoreServices \
  -Wno-availability -undefined dynamic_lookup \
  -install_name @executable_path/DsExploit.dylib \
  DsExploit.m -o DsExploit.dylib
file DsExploit.dylib
ls -la DsExploit.dylib
