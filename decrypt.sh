#!/bin/sh
# usage: ./decrypt.sh [archive]   password: infected
7z x "${1:-samples.7z}" -pinfected
