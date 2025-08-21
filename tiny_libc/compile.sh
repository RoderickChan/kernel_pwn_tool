#!/bin/sh
set -ex

gcc -nostdlib -o main main.c -static -T ./link.lds -Os -w -Wl,-gc-sections -masm=intel -fcf-protection=none -mmanual-endbr
strip ./main
