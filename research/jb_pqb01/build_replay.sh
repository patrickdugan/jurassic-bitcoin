#!/usr/bin/env bash
set -eu
core=$(realpath "$1")
build=$(realpath -m "$2")
here=$(cd "$(dirname "$0")" && pwd)
cmake -S "$core" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS_RELEASE=-O1 -DBUILD_TESTS=OFF -DBUILD_DAEMON=OFF \
  -DENABLE_WALLET=OFF -DENABLE_IPC=OFF -DWITH_CCACHE=OFF \
  -DJB_DRIVER_DIR="$here" -DCMAKE_PROJECT_BitcoinCore_INCLUDE="$here/core_target.cmake"
cmake --build "$build" --target jb_fixture_replay --parallel 2
"$build/bin/jb_fixture_replay" "$here/fixtures/v1-lock.hex" "$here/fixtures/v1-spend.hex"
