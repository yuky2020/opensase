# ADR-0037: Performance targets

Status: Accepted (2026-12-04)

## Context

OpenSASE has no published performance targets and no load tests. Microbenchmarks exist in
`pkg/policy`, `pkg/dnsfilter`, `pkg/firewall`, and `pkg/packet`. Measured on a 12-core
desktop:

- `pkg/policy` `Evaluate`: about 1.5 µs/op with 0 allocations.
- `pkg/dnsfilter` evaluate: about 40 ns/op.
- `pkg/firewall` established-flow lookup: about 50-100 ns/op.
- `pkg/packet` `Parse`: about 5 ns/op.

The target user for 1.0 is a small company running OpenSASE self-hosted.

## Decision

- Targets for 1.0 on one Edge with 2 vCPU and 4 GB RAM:
  - 250 connected devices.
  - 1 Gbit/s aggregate throughput without TLS inspection.
  - 300 Mbit/s aggregate throughput with TLS inspection enabled.
  - Added latency at the Edge under 5 ms at the 95th percentile at half of those loads.
- Microbenchmark gate in CI:
  - The benchmarks in `pkg/policy`, `pkg/dnsfilter`, `pkg/firewall`, and `pkg/packet` run
    on every pull request, six times on the base commit and six times on the head commit,
    one after the other on the same runner.
  - `scripts/bench-gate.sh` compares the median ns/op of each benchmark. The job fails when
    a head median is more than 20% slower than the base median. Medians keep a single noisy
    run on a shared runner from failing the job.
  - The comparison is a small script and not `benchstat`, so CI has no extra unpinned tool.
    Both result files are uploaded as a workflow artifact for a closer look.
- Load test:
  - A tool in `test/tools/loadgen` simulates many enrolled clients against the dev stack.
  - The maintainer runs it before every release and records the numbers in
    `docs/testing/manual-checklist.md` next to the platform results.
  - It is not run in CI because shared runners are too noisy.
- The measured numbers are published in the documentation (`docs/operations` sizing page)
  for each release.

## Consequences

- Performance regressions in the hot paths are caught at review time.
- The end-to-end targets are checked once per release.
- The targets can be raised in 1.x when measurements allow.
