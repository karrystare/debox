#!/bin/sh
# Open the debox notebook with this folder as the debox home.
# Run it from your work folder (not from inside the debox source tree):
#   /path/to/debox/run.sh
# DEBOX_HOME is the current folder; temp files go to ./temp in it.
set -e
DEBOX_SRC=$(cd "$(dirname "$0")" && pwd)
DEBOX_HOME=$(pwd)
TMPDIR="$DEBOX_HOME/temp"
TMP="$TMPDIR"
TEMP="$TMPDIR"
export DEBOX_HOME TMPDIR TMP TEMP
mkdir -p "$TMPDIR"
exec uv run --project "$DEBOX_SRC" --extra data --extra notebook debox notebook --wait
