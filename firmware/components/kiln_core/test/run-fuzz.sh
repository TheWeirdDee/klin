#!/usr/bin/env bash
# T-F60: libFuzzer run on the statement parsers. Usage: ./run-fuzz.sh [seconds]  (default 60; nightly CI uses 600)
set -euo pipefail
cd "$(dirname "$0")"
SECS="${1:-60}"
mkdir -p build/corpus
clang -std=c99 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
  -I../include fuzz_statements.c ../statements.c -o build/fuzz_statements
# seed corpus: every valid statement vector
awk -F'\t' '{print $1 "\t" $3}' ../../../../spec/vectors/statements-v1.tsv | while IFS=$'\t' read -r id hex; do
  printf '%s' "$hex" | xxd -r -p > "build/corpus/${id}.bin"
done
./build/fuzz_statements -max_total_time="$SECS" -max_len=4200 build/corpus
# second harness: the JSON tokenizer (seed: a representative device response)
mkdir -p build/corpus_json
printf '%s' '{"sets":[],"beacon":{"data":"kiln/beacon/v1\nchain: qorechain-diana","sig":"AAAA","revoked":"1,4"},"offer":null}' > build/corpus_json/seed.json
clang -std=c99 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -I../include fuzz_json.c ../json.c -o build/fuzz_json
./build/fuzz_json -max_total_time="$SECS" -max_len=20000 build/corpus_json
