#!/usr/bin/env bash
# Usage: scripts/bench-gate.sh <base.txt> <head.txt> [max-regression-percent]
# Compares two `go test -bench -count=N` outputs (ADR-0037). For every benchmark present in both,
# it takes the median ns/op of each side and fails when the head median is slower than the base
# median by more than the threshold (default 20 %). Benchmarks only on one side are listed and
# ignored. Medians, not means, so a single noisy run on a shared CI runner does not fail the gate.
set -euo pipefail
base="$1"; head="$2"; max="${3:-20}"

medians() {
  # Prints "<package>/<benchmark> <median ns/op>" per benchmark; the -N GOMAXPROCS suffix is dropped.
  awk '
    /^pkg: / { pkg = $2 }
    /^Benchmark/ {
      for (i = 3; i < NF; i++) if ($(i+1) == "ns/op") {
        name = $1; sub(/-[0-9]+$/, "", name)
        key = pkg "/" name; n[key]++; v[key, n[key]] = $i
      }
    }
    END {
      for (k in n) {
        c = n[k]
        for (i = 1; i <= c; i++) a[i] = v[k, i]
        for (i = 2; i <= c; i++) { x = a[i]; j = i - 1; while (j > 0 && a[j] > x) { a[j+1] = a[j]; j-- } a[j+1] = x }
        m = (c % 2) ? a[(c+1)/2] : (a[c/2] + a[c/2+1]) / 2
        print k, m
      }
    }' "$1" | sort
}

join -a1 -a2 -e MISSING -o 0,1.2,2.2 <(medians "$base") <(medians "$head") | awk -v max="$max" '
  $2 == "MISSING" { printf "new      %s\n", $1; next }
  $3 == "MISSING" { printf "removed  %s\n", $1; next }
  {
    d = ($3 - $2) / $2 * 100
    status = (d > max) ? "FAIL" : "ok"
    if (status == "FAIL") fail++
    printf "%-8s %s  %.1f -> %.1f ns/op  (%+.1f%%)\n", status, $1, $2, $3, d
  }
  END {
    if (fail) { printf "\n%d benchmark(s) regressed by more than %s%%\n", fail, max; exit 1 }
    printf "\nno benchmark regressed by more than %s%%\n", max
  }'
