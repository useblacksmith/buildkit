# Journey benchmarks

End-to-end benchmarks of `buildkitd` on the builds users run most. Each one
starts a real daemon, configured as `useblacksmith/setup-docker-builder`
configures it on a runner (OCI worker, overlayfs, automatic GC off, one RUN
step per CPU, `--debug`), and drives it through the Go client with the
Dockerfile frontend.

The steps in every Dockerfile do trivial work (`echo`, `find`, `cp`). A real
build spends most of its time in the user's own commands, which no change to
BuildKit makes faster. These benchmarks leave that out, so what they time is
what the daemon adds around it.

## Journeys

| Benchmark | Build it stands for | What the daemon is doing |
|---|---|---|
| `RebuildSourceChange` | One source file edited, dependency layer cached. The most common build. | Context diff, COPY, and per-step overhead for 17 executed steps of 24 |
| `RebuildNoChange` | Nothing changed, every step cached | Session setup, Dockerfile frontend, cache lookups |
| `ColdBuild` | First build on an empty cache | Base layer extraction (about 100MB) plus all 24 steps |
| `LargeContext/unchanged` | 20,000 file, 160MB context, nothing changed | Walking, diffing and checksumming the context |
| `LargeContext/one-file-changed` | Same context, one file edited | The above plus a COPY of the whole tree |
| `ManySteps/all-cached` | 136 step, 8 stage build, all cached | Solver: cache keys, lookups, scheduling |
| `ManySteps/all-executed` | Same build, every step runs `echo` | Per-step overhead under parallelism: snapshots, mounts, network namespace, runc, cache save |
| `CacheMount` | Four steps sharing a `--mount=type=cache` | Cache mount lookup and mounting |
| `ExportImage/oci-gzip` vs `no-export` | Image with a new 64MB layer, exported | Layer diff and gzip compression, the daemon's share of a push |
| `DaemonRestart/*` | Daemon start on an existing cache, then SIGTERM | Loading cache metadata (`ready-ms`), closing stores (`shutdown-ms`) |

## Metrics

- `wall-ms`: median client-side time of one build. `ns/op` covers the same
  region as a mean.
- `stall-ms`: median wall time during which no vertex was running, the same
  definition the runner's build telemetry uses.
- `steps`, `executed-steps`: Dockerfile instruction vertexes and how many
  were not cache hits. Each benchmark fails if a build executes a different
  number of steps from the one its journey describes.
- `ready-ms`, `shutdown-ms`, `cache-records`: `DaemonRestart` only.

## Running

The daemon is rootful, so compile the test binary and run it as root:

```bash
go build -o /tmp/bench/buildkitd ./cmd/buildkitd
go test -c -o /tmp/bench/journeys.test ./bench/journeys
sudo env PATH="$PATH" BUILDKIT_BENCH_BUILDKITD=/tmp/bench/buildkitd \
  /tmp/bench/journeys.test -test.run '^$' -test.bench . \
  -test.benchtime 10x -test.count 6 | tee new.txt

benchstat old.txt new.txt
```

It needs `runc` on `PATH` and pulls one image (`busybox`) during setup. Every
measured build reads its base image from a local OCI layout, so no timed
region touches the network. A full run takes about ten minutes.

To compare two daemons, build each `buildkitd` and run the same test binary
against both, alternating runs.

| Variable | Default | Meaning |
|---|---|---|
| `BUILDKIT_BENCH_BUILDKITD` | `buildkitd` on `PATH` | Daemon binary under test |
| `BUILDKIT_BENCH_DIR` | `/var/tmp` | Parent of the working directory; must support overlayfs |
| `BUILDKIT_BENCH_BASE_IMAGE` | `mirror.gcr.io/library/busybox:1.37` | Image the base is built from |
| `BUILDKIT_BENCH_CONTEXT_FILES` | `20000` | Files in the `LargeContext` context |
| `BUILDKIT_BENCH_EXPORT_MB` | `64` | Size of the new layer in `ExportImage` |
| `BUILDKIT_BENCH_RESTART_BUILDS` | `12` | Builds that populate the cache for `DaemonRestart` (136 records each) |

## Limits

- The disk is whatever backs `BUILDKIT_BENCH_DIR`. A runner's cache sits on a
  network block device, where metadata syncs and cold reads cost more.
- `DaemonRestart` uses a cache of about 1,600 small records. Scale it with
  `BUILDKIT_BENCH_RESTART_BUILDS` to approach a long-lived cache.
- `ExportImage` discards the image, so registry upload is not measured.
- One build runs at a time. Concurrent builds on one daemon are not covered.
