#!/bin/sh
# Build sheng-sep-tool on macOS (manual install; not injected into boot image).
set -eu
cd "$(dirname "$0")"
cc -O2 -Wall -Wextra -I../../package/sep sheng_sep_tool.c \
  -framework IOKit -framework CoreFoundation -o sheng-sep-tool
echo "built ./sheng-sep-tool"
