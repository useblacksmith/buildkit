//go:build linux

// Package journeys benchmarks buildkitd end to end on the builds customers
// run most, with the customer's own work (compilers, package installs)
// reduced to trivial commands so that what is left is the time buildkitd
// itself adds. See README.md for how each journey maps to fleet data.
package journeys

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// serviceDockerfile is a two stage build of the median size seen on the
// fleet (24 steps): a dependency layer, a source layer, a run of build
// commands and a final stage that copies their outputs.
func serviceDockerfile() string {
	var sb strings.Builder
	sb.WriteString("FROM benchbase AS build\nWORKDIR /src\nCOPY deps/ ./deps/\n")
	for i := range 3 {
		fmt.Fprintf(&sb, "RUN find deps -type f | wc -l > /deps.%d\n", i)
	}
	sb.WriteString("COPY src/ ./src/\n")
	for i := range 8 {
		fmt.Fprintf(&sb, "RUN cat src/main.txt > /out.%d && find src -type f | wc -l >> /out.%d\n", i, i)
	}
	sb.WriteString("FROM benchbase\nWORKDIR /app\n")
	sb.WriteString("COPY --from=build /deps.0 /deps.1 /deps.2 ./deps/\n")
	for i := range 8 {
		fmt.Fprintf(&sb, "COPY --from=build /out.%d ./out/%d\n", i, i)
	}
	return sb.String()
}

func serviceContext(b *testing.B, e *env) string {
	b.Helper()
	dir, err := os.MkdirTemp(e.dir, "service-")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { os.RemoveAll(dir) })
	rng := rand.New(rand.NewSource(2)) //nolint:gosec // deterministic test data
	if err := writeTree(filepath.Join(dir, "deps"), rng, 20, 4<<10); err != nil {
		b.Fatal(err)
	}
	if err := writeTree(filepath.Join(dir, "src"), rng, 300, 4<<10); err != nil {
		b.Fatal(err)
	}
	editSource(b, dir, "initial")
	return dir
}

func editSource(b *testing.B, dir, content string) {
	b.Helper()
	if err := os.WriteFile(filepath.Join(dir, "src", "main.txt"), []byte(content+"\n"), 0o644); err != nil {
		b.Fatal(err)
	}
}

func newDaemon(b *testing.B, e *env) *daemon {
	b.Helper()
	root, err := os.MkdirTemp(e.dir, "root-")
	if err != nil {
		b.Fatal(err)
	}
	d, _, err := e.startDaemon(root)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(d.remove)
	return d
}

func mustBuild(b *testing.B, d *daemon, req buildReq) buildResult {
	b.Helper()
	r, err := d.build(context.Background(), req)
	if err != nil {
		b.Fatalf("build failed: %v", err)
	}
	return r
}

// timed runs req b.N times against d. Before each build it calls mutate
// (untimed) and after each it checks the build did the expected work.
func timed(b *testing.B, d *daemon, req func(i int) buildReq, mutate func(i int), wantExecuted func(first buildResult) int) {
	b.Helper()
	results := make([]buildResult, 0, b.N)
	b.ResetTimer()
	for i := range b.N {
		b.StopTimer()
		if mutate != nil {
			mutate(i)
		}
		r := req(i)
		b.StartTimer()
		res := mustBuild(b, d, r)
		b.StopTimer()
		results = append(results, res)
		checkWork(b, res, results[0].steps, wantExecuted(results[0]))
	}
	report(b, results)
}

func noneExecuted(buildResult) int { return 0 }

// uniq returns a value no earlier build in this process has used, so that a
// build argument set to it always invalidates the steps that read it.
var uniqCounter int

func uniq() string {
	uniqCounter++
	return strconv.Itoa(os.Getpid()) + "-" + strconv.Itoa(uniqCounter)
}

// BenchmarkRebuildNoChange rebuilds the service image with nothing changed.
// Every step is a cache hit, so the whole build is daemon overhead: session
// setup, the Dockerfile frontend, context diffing and cache lookups.
func BenchmarkRebuildNoChange(b *testing.B) {
	e := getEnv(b)
	d := newDaemon(b, e)
	req := buildReq{dockerfile: serviceDockerfile(), contextDir: serviceContext(b, e)}
	mustBuild(b, d, req)
	timed(b, d, func(int) buildReq { return req }, nil, noneExecuted)
}

// BenchmarkRebuildSourceChange edits one source file and rebuilds: the
// dependency layer stays cached and everything after the source COPY runs
// again. This is the build nine in ten fleet builds resemble.
func BenchmarkRebuildSourceChange(b *testing.B) {
	e := getEnv(b)
	d := newDaemon(b, e)
	ctxDir := serviceContext(b, e)
	req := buildReq{dockerfile: serviceDockerfile(), contextDir: ctxDir}
	prime := mustBuild(b, d, req)
	timed(b, d, func(int) buildReq { return req },
		func(int) { editSource(b, ctxDir, uniq()) },
		func(first buildResult) int {
			if first.executed == 0 || first.executed >= prime.executed {
				b.Fatalf("source change executed %d steps, cold build executed %d", first.executed, prime.executed)
			}
			return first.executed
		})
}

// BenchmarkColdBuild builds the service image on a daemon with an empty
// root, the first build of a new sticky disk: the base image layers are
// extracted and every step runs. Daemon start and stop are not timed.
func BenchmarkColdBuild(b *testing.B) {
	e := getEnv(b)
	req := buildReq{dockerfile: serviceDockerfile(), contextDir: serviceContext(b, e)}
	results := make([]buildResult, 0, b.N)
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		d := newDaemon(b, e)
		b.StartTimer()
		res := mustBuild(b, d, req)
		b.StopTimer()
		d.remove()
		results = append(results, res)
		if res.executed == 0 {
			b.Fatal("cold build executed no steps")
		}
		checkWork(b, res, results[0].steps, results[0].executed)
	}
	report(b, results)
}

// BenchmarkLargeContext copies a build context of many small files (20,000
// files, about 160MB by default) into the image.
//
// unchanged: nothing differs, so the cost is walking and diffing the context
// and checksumming it for the COPY cache key.
// one-file-changed: one file differs, so the COPY and the step after it run
// again over the whole tree.
func BenchmarkLargeContext(b *testing.B) {
	e := getEnv(b)
	files := envInt("BUILDKIT_BENCH_CONTEXT_FILES", 20000)
	ctxDir, err := os.MkdirTemp(e.dir, "context-")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { os.RemoveAll(ctxDir) })
	if err := writeTree(ctxDir, rand.New(rand.NewSource(3)), files, 8<<10); err != nil { //nolint:gosec // deterministic test data
		b.Fatal(err)
	}
	req := buildReq{
		dockerfile: "FROM benchbase\nCOPY . /ctx\nRUN find /ctx -type f | wc -l > /count\n",
		contextDir: ctxDir,
	}
	touch := func(int) {
		if err := os.WriteFile(filepath.Join(ctxDir, "d00", "changed.txt"), []byte(uniq()), 0o644); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("unchanged", func(b *testing.B) {
		d := newDaemon(b, e)
		mustBuild(b, d, req)
		timed(b, d, func(int) buildReq { return req }, nil, noneExecuted)
	})
	b.Run("one-file-changed", func(b *testing.B) {
		d := newDaemon(b, e)
		mustBuild(b, d, req)
		timed(b, d, func(int) buildReq { return req }, touch, func(first buildResult) int {
			if first.executed != 2 {
				b.Fatalf("expected the COPY and the RUN to execute, %d steps did", first.executed)
			}
			return 2
		})
	})
}

// manyStepsDockerfile is a build at the fleet's 99th percentile of size:
// eight independent stages of sixteen RUN steps each and a final stage that
// copies one file from every stage (136 steps).
func manyStepsDockerfile() string {
	const stages, steps = 8, 16
	var sb strings.Builder
	for s := range stages {
		fmt.Fprintf(&sb, "FROM benchbase AS s%d\nARG BUST\n", s)
		for i := range steps {
			fmt.Fprintf(&sb, "RUN echo $BUST-%d-%d > /k%d\n", s, i, i)
		}
	}
	sb.WriteString("FROM benchbase\n")
	for s := range stages {
		fmt.Fprintf(&sb, "COPY --from=s%d /k%d /out/s%d\n", s, steps-1, s)
	}
	return sb.String()
}

// BenchmarkManySteps runs a wide, deep build whose steps do no work.
//
// all-cached: 136 cache hits, which isolates the solver: cache key
// computation, cache lookups and scheduling.
// all-executed: every step runs `echo`, which isolates what the daemon adds
// to each RUN and COPY: snapshot prepare and commit, mounts, the network
// namespace, runc, and saving the result to the cache.
func BenchmarkManySteps(b *testing.B) {
	e := getEnv(b)
	df := manyStepsDockerfile()
	b.Run("all-cached", func(b *testing.B) {
		d := newDaemon(b, e)
		req := buildReq{dockerfile: df, buildArgs: map[string]string{"BUST": uniq()}}
		mustBuild(b, d, req)
		timed(b, d, func(int) buildReq { return req }, nil, noneExecuted)
	})
	b.Run("all-executed", func(b *testing.B) {
		d := newDaemon(b, e)
		// warm the base image so that its extraction is not in the first build
		mustBuild(b, d, buildReq{dockerfile: "FROM benchbase\nRUN true\n"})
		timed(b, d, func(int) buildReq {
			return buildReq{dockerfile: df, buildArgs: map[string]string{"BUST": uniq()}}
		}, nil, func(first buildResult) int {
			if first.executed != first.steps {
				b.Fatalf("expected every step to execute, %d of %d did", first.executed, first.steps)
			}
			return first.executed
		})
	})
}

// BenchmarkCacheMount runs four steps that each mount the same
// `--mount=type=cache` directory, as more than half of fleet builds do, and
// append to it. Compare the per step cost with ManySteps/all-executed.
func BenchmarkCacheMount(b *testing.B) {
	e := getEnv(b)
	d := newDaemon(b, e)
	var sb strings.Builder
	sb.WriteString("FROM benchbase\nARG BUST\n")
	for i := range 4 {
		fmt.Fprintf(&sb, "RUN --mount=type=cache,target=/cache echo $BUST-%d >> /cache/log && cp /cache/log /log%d\n", i, i)
	}
	df := sb.String()
	mustBuild(b, d, buildReq{dockerfile: df, buildArgs: map[string]string{"BUST": uniq()}})
	timed(b, d, func(int) buildReq {
		return buildReq{dockerfile: df, buildArgs: map[string]string{"BUST": uniq()}}
	}, nil, func(first buildResult) int {
		if first.executed != 4 {
			b.Fatalf("expected the four cache mount steps to execute, %d did", first.executed)
		}
		return 4
	})
}

// BenchmarkExportImage builds an image whose top layer (64MB by default) is
// new on every build and exports it.
//
// no-export: the build alone, as the control.
// oci-gzip: the same build exported as a gzip compressed OCI image to a
// discarded stream. The difference is what computing the layer diff and
// compressing it cost, which is the daemon's share of a push.
func BenchmarkExportImage(b *testing.B) {
	e := getEnv(b)
	size := envInt("BUILDKIT_BENCH_EXPORT_MB", 64) << 20
	ctxDir, err := os.MkdirTemp(e.dir, "export-")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { os.RemoveAll(ctxDir) })
	if err := os.WriteFile(filepath.Join(ctxDir, "blob"), textBytes(rand.New(rand.NewSource(4)), size), 0o644); err != nil { //nolint:gosec // deterministic test data
		b.Fatal(err)
	}
	const df = "FROM benchbase\nARG BUST\nRUN --mount=type=bind,target=/in cp /in/blob /blob && echo $BUST >> /blob\n"

	run := func(b *testing.B, export bool) {
		d := newDaemon(b, e)
		req := func(int) buildReq {
			r := buildReq{dockerfile: df, contextDir: ctxDir, buildArgs: map[string]string{"BUST": uniq()}}
			if export {
				r.export = discardExport()
			}
			return r
		}
		// the first build also extracts the base and compresses its layers
		mustBuild(b, d, req(0))
		timed(b, d, req, nil, func(first buildResult) int {
			if first.executed != 1 {
				b.Fatalf("expected the one RUN step to execute, %d did", first.executed)
			}
			return 1
		})
	}
	b.Run("no-export", func(b *testing.B) { run(b, false) })
	b.Run("oci-gzip", func(b *testing.B) { run(b, true) })
}

// BenchmarkDaemonRestart starts buildkitd on a root that already holds a
// build cache and then stops it with SIGTERM, which every job using the
// builder does once. It reports the time until the worker answers
// (ready-ms) and the time from SIGTERM to exit (shutdown-ms).
//
// The cache holds about 136 records per populate build (12 builds by
// default, BUILDKIT_BENCH_RESTART_BUILDS). cold-page-cache drops the page
// cache before each start, as on a runner that has just attached its disk.
func BenchmarkDaemonRestart(b *testing.B) {
	e := getEnv(b)
	builds := envInt("BUILDKIT_BENCH_RESTART_BUILDS", 12)
	df := manyStepsDockerfile()

	run := func(b *testing.B, cold bool) {
		d := newDaemon(b, e)
		for range builds {
			mustBuild(b, d, buildReq{dockerfile: df, buildArgs: map[string]string{"BUST": uniq()}})
		}
		du, err := d.client.DiskUsage(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		if _, err := d.stop(); err != nil {
			b.Fatal(err)
		}

		var ready, shutdown []float64
		b.ResetTimer()
		for range b.N {
			b.StopTimer()
			if cold {
				if err := dropPageCache(); err != nil {
					b.Fatal(err)
				}
			}
			b.StartTimer()
			nd, r, err := e.startDaemon(d.root)
			if err != nil {
				b.Fatal(err)
			}
			s, err := nd.stop()
			b.StopTimer()
			if err != nil {
				b.Fatal(err)
			}
			ready = append(ready, ms(r))
			shutdown = append(shutdown, ms(s))
		}
		b.ReportMetric(medianFloat(ready), "ready-ms")
		b.ReportMetric(medianFloat(shutdown), "shutdown-ms")
		b.ReportMetric(float64(len(du)), "cache-records")
	}
	b.Run("warm-page-cache", func(b *testing.B) { run(b, false) })
	b.Run("cold-page-cache", func(b *testing.B) { run(b, true) })
}

func medianFloat(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s[len(s)/2]
}
