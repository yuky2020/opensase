# OpenSASE Load Generator (`test/tools/loadgen`)

`loadgen` simulates many enrolled OpenSASE client devices in a single Go process against the local dev stack (see [ADR-0037](../../../docs/adr/0037-performance-targets.md)).

Each simulated device runs the real `mobile.Engine` core over a user-space WireGuard/gVisor TUN (`netstack.CreateNetTUN`), establishes a post-quantum (`X25519MLKEM768`) tunnel session with the Edge, and drives HTTPS requests through the tunnel and Edge to the target origin.

## What it measures

- **Device setup & connect time** (`p50`, `p95`, `max`): session setup (`TunnelConfig`) plus WireGuard device startup (`StartDevice`) across all simulated devices.
- **Request latency** (`p50`, `p95`, `p99`): end-to-end HTTPS round-trip time through the tunnel and Edge.
- **Aggregate throughput** (`Mbit/s`): total payload bytes transferred across all simulated devices during the measurement window divided by the measurement duration.
- **Reliability**: device enrollment/connection counts, request success/failure counts, and `mobile.Engine` `"error"` events.

For OpenSASE 1.0 on a single Edge (2 vCPU, 4 GB RAM), ADR-0037 sets the following targets:

- 250 connected devices
- 1 Gbit/s aggregate throughput without TLS inspection
- 300 Mbit/s aggregate throughput with TLS inspection enabled
- Added Edge latency under 5 ms at p95 at half load

## Prerequisites

1. **Start the local dev stack** with `deploy/dev/bootstrap.sh`. Its Control Plane and Edge
   names (`controlplane`, `edge`) resolve only on the stack's Docker network, so run `loadgen`
   in a container on `opensase_default` (see "Running on the stack network" below).

2. **Issue a provisioning key with enough uses** for the number of devices you want to enrol (`bootstrap.sh` creates a 10-use key by default). Write it to a mode `0600` file; the provisioning key is passed **only** via `-key-file` and never on the command line:

   ```sh
   ```sh
   (umask 077 && docker compose -f deploy/dev/docker-compose.yml run --rm --no-deps -T ctl \
     bootstrap -tenant acme -user-id loadgen -email loadgen@example.test -name Loadgen \
     -edge-id "" -max-uses 300 -valid-for 2h \
     | sed -n 's/^PROVISIONING_KEY=//p' > /tmp/loadgen.key)
   ```

   `-edge-id ""` keeps `bootstrap` from registering edge-1 again. A separate `loadgen` user keeps
   the simulated devices apart from the dev user's devices.

   Device state directories (`dev-0001`, `dev-0002`, ...) are stored in `-state` (default `$XDG_CACHE_HOME/opensase-loadgen` or `~/.cache/opensase-loadgen`, mode `0700`). Subsequent runs reuse already enrolled devices and skip re-enrollment.

3. **Export the e2e-origin test CA**:

   ```sh
   docker compose -f deploy/dev/docker-compose.yml cp origin:/state/ca.pem /tmp/origin-ca.pem
   ```

4. **If TLS inspection (`web.inspect`) is enabled**, also export the tenant's Edge inspection CA and pass both certificates using repeatable `-ca-file` flags:

   ```sh
   docker compose -f deploy/dev/docker-compose.yml run --rm --no-deps -T ctl \
     inspection-ca -tenant acme > /tmp/inspect-ca.pem
   ```

5. **Load the pinned Control Plane URL** from `deploy/dev/.env` (contains the `#sha256=` root CA pin) and raise the open file descriptor limit for 250+ devices:

   ```sh
   export OPENSASE_CONTROL_URL="$(sed -n 's/^OPENSASE_CONTROL_URL=//p' deploy/dev/.env)"
   ulimit -n 8192
   ```

## Running on the stack network

Build a static binary and run it in a throwaway container on the stack network. The key file
must be readable by the container user:

```sh
CGO_ENABLED=0 go build -o /tmp/lg/loadgen ./test/tools/loadgen
cp /tmp/loadgen.key /tmp/origin-ca.pem /tmp/lg/
docker run --rm --network opensase_default -v /tmp/lg:/lg \
  -e OPENSASE_CONTROL_URL="$OPENSASE_CONTROL_URL" golang:1.27-alpine \
  /lg/loadgen -key-file /lg/loadgen.key -ca-file /lg/origin-ca.pem -state /lg/state \
  -devices 250 -ramp 30s -duration 60s
```

The examples below show only the `loadgen` flags; run them the same way.

## Example runs

The default target is `https://198.51.100.10/` (the dev stack `e2e-origin`, using SNI/`Host: example.com`). Pass `-json` to emit the final report as JSON on stdout.

### 250 devices — latency

```sh
loadgen \
  -control "$OPENSASE_CONTROL_URL" \
  -key-file /tmp/loadgen.key \
  -ca-file /tmp/origin-ca.pem \
  -devices 250 -ramp 30s -duration 60s -concurrency 1 -mode latency
```

### 20 devices — download throughput

Downloads `-size` bytes per request from `<target>bytes?n=<size>` (default 1 MiB):

```sh
loadgen \
  -control "$OPENSASE_CONTROL_URL" \
  -key-file /tmp/loadgen.key \
  -ca-file /tmp/origin-ca.pem \
  -devices 20 -ramp 10s -duration 60s -concurrency 2 -mode download -size 1048576
```

### 20 devices — upload throughput

Uploads `-size` zero bytes per `POST` request to `<target>`:

```sh
loadgen \
  -control "$OPENSASE_CONTROL_URL" \
  -key-file /tmp/loadgen.key \
  -ca-file /tmp/origin-ca.pem \
  -devices 20 -ramp 10s -duration 60s -concurrency 2 -mode upload -size 1048576
```

### With TLS inspection enabled

Pass both the origin CA and the Edge inspection CA with `-ca-file`:

```sh
loadgen \
  -control "$OPENSASE_CONTROL_URL" \
  -key-file /tmp/loadgen.key \
  -ca-file /tmp/origin-ca.pem \
  -ca-file /tmp/inspect-ca.pem \
  -devices 20 -ramp 10s -duration 60s -concurrency 2 -mode download -size 1048576
```

## Fixed-rate runs (ADR-0037 latency)

- **`-rate`** (default `0`): target requests per second per worker (per device and per concurrent request slot). `0` runs closed-loop. When `> 0`, each worker starts requests on a fixed open-loop schedule with a random initial offset. Late requests start the next request immediately and skip missed slots without catching up; missed slots are reported as `skipped_slots`.
- **`-first`** (default `1`): index of the first simulated device (`dev-0001`, `dev-0002`, ...). Use different `-first` values so two `loadgen` processes can share one `-state` directory with disjoint devices.

ADR-0037 measures added Edge latency at half load (125 devices and half of the throughput target). Run two processes against the same `-state` directory:

1. **Latency probes** (125 devices at a modest fixed `-rate`):

   ```sh
   loadgen \
     -control "$OPENSASE_CONTROL_URL" \
     -key-file /tmp/loadgen.key \
     -ca-file /tmp/origin-ca.pem \
     -first 1 -devices 125 -ramp 15s -duration 60s -concurrency 1 -mode latency -rate 2
   ```

2. **Background download load** using disjoint devices (`-first 201`) where `-rate` × `-size` × `-devices` × 8 equals the half-load throughput:
   - **500 Mbit/s without TLS inspection**: `-devices 10 -size 1000000 -rate 6.25`
   - **150 Mbit/s with TLS inspection**: `-devices 10 -size 1000000 -rate 1.875` (pass `-ca-file /tmp/inspect-ca.pem` to both processes)

   ```sh
   loadgen \
     -control "$OPENSASE_CONTROL_URL" \
     -key-file /tmp/loadgen.key \
     -ca-file /tmp/origin-ca.pem \
     -first 201 -devices 10 -ramp 5s -duration 75s -concurrency 1 -mode download -size 1000000 -rate 6.25
   ```

**Added latency** is the loaded p95 from the 125-device latency run minus the p95 of a single idle device (`-first 1 -devices 1 -ramp 0s -duration 30s -mode latency -rate 2`). Check that `skipped slots` is `0` in both reports; a non-zero count means workers fell behind `-rate`.

## Reading the report

Every 10 seconds during the run, `loadgen` prints a progress line to stderr showing connected devices, requests completed so far, failed requests, and current interval throughput in Mbit/s:

```text
progress: connected=250/250 requests=18420 failed=0 throughput=6.12 Mbit/s
```

Sending `SIGINT` (`Ctrl+C`) stops the run early, shuts down all simulated devices, and still prints the final report to stdout:

```text
OpenSASE loadgen report
  mode:            latency (target: https://198.51.100.10/, concurrency: 1/device)
  duration:        60.00s
  devices:         requested=250 enrolled=250 connected=250 failed=0
  connect time:    p50=45.20ms p95=112.40ms max=189.30ms
  requests:        ok=142850 failed=0
  request latency: p50=2.80ms p95=4.60ms p99=7.90ms
  throughput:      12.34 Mbit/s (92550000 bytes)
  engine errors:   0
  skipped slots:   0
```

- **`devices`**: `requested` is `-devices`; `enrolled` counts devices that have an identity (reused or newly enrolled); `connected` counts devices where `TunnelConfig` and `StartDevice` succeeded; `failed` counts devices that errored during setup.
- **`connect time`**: `p50`, `p95`, and `max` of `TunnelConfig` + `StartDevice` duration per connected device.
- **`requests`**: completed 2xx responses (`ok`) vs errors or non-2xx responses (`failed`) during the measurement window.
- **`request latency`**: `p50`, `p95`, and `p99` latency of successful requests.
- **`throughput`**: aggregate Mbit/s moved during the measurement window (`bytes * 8 / duration / 1e6`).
- **`engine errors`**: count of `"error"` events emitted by `mobile.Engine` across all simulated devices (non-zero indicates background session, snapshot, renewal, or tunnel errors).
- **`skipped slots`**: open-loop pacing slots skipped when workers fell behind `-rate` (JSON field `skipped_slots`).

## Release checklist

Per [ADR-0037](../../../docs/adr/0037-performance-targets.md), `loadgen` is not run in CI because shared runners are noisy. The maintainer runs these scenarios before every release and records the measured results in [`docs/testing/manual-checklist.md`](../../../docs/testing/manual-checklist.md) next to the platform verification results.
