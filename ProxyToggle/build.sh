#!/bin/bash
# Сборка ProxyToggle.app под архитектуру этого Mac. Нужны Command Line Tools: xcode-select --install
set -euo pipefail
cd "$(dirname "$0")"

APP=build/ProxyToggle.app
rm -rf build
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

swiftc -O main.swift -o "$APP/Contents/MacOS/ProxyToggle"
cp Info.plist "$APP/Contents/Info.plist"
codesign --force --deep --sign - "$APP"

if [[ "${1:-}" == "--install" ]]; then
  pkill -x ProxyToggle 2>/dev/null || true
  rm -rf /Applications/ProxyToggle.app
  cp -R "$APP" /Applications/
  open /Applications/ProxyToggle.app
  echo "Установлено в /Applications и запущено."
else
  echo "Готово: $APP  (запуск: open $APP, установка: ./build.sh --install)"
fi
