#!/bin/sh
# Build dirtywrap_510 (static aarch64) for ALN-AL80 / Linux 5.10.43
set -e
cd "$(dirname "$0")"
aarch64-linux-gnu-gcc -O2 -static -s -Wall -Wextra -o dirtywrap_510 dirtywrap_510.c
ls -l dirtywrap_510
