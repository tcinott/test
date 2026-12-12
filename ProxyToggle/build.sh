#!/bin/bash
# Сборка ProxyToggle.app. Нужны Command Line Tools: xcode-select --install
set -euo pipefail
cd "$(dirname "$0")"

APP=build/ProxyToggle.app
rm -rf build
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos12.0" main.swift -o "build/ProxyToggle-$arch"
done
lipo -create build/ProxyToggle-arm64 build/ProxyToggle-x86_64 -output "$APP/Contents/MacOS/ProxyToggle"
rm build/ProxyToggle-arm64 build/ProxyToggle-x86_64

cp Info.plist "$APP/Contents/Info.plist"
codesign --force --deep --sign - "$APP"

if [[ "${1:-}" == "--install" ]]; then
  rm -rf /Applications/ProxyToggle.app
  cp -R "$APP" /Applications/
  open /Applications/ProxyToggle.app
  echo "Установлено в /Applications и запущено."
else
  echo "Готово: $APP  (запуск: open $APP, установка: ./build.sh --install)"
fi
