//go:build linux

package journeys

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/content"
	contentlocal "github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/moby/buildkit/client"
	"github.com/pkg/errors"
	"github.com/tonistiigi/fsutil"
)

const (
	envBuildkitd = "BUILDKIT_BENCH_BUILDKITD"
	envDir       = "BUILDKIT_BENCH_DIR"
	envBaseImage = "BUILDKIT_BENCH_BASE_IMAGE"

	defaultBaseImage = "mirror.gcr.io/library/busybox:1.37"
	baseStoreName    = "benchbase"
)

// stepRe matches the dockerfile frontend's "[stage n/m] INSTRUCTION" vertex
// names, which is how the fleet's build telemetry identifies user steps.
var stepRe = regexp.MustCompile(`^\[[^\]]*\d+/\d+\] `)

// env is the state shared by every benchmark in the package: the working
// directory, the buildkitd binary under test and the base image, which is
// pulled once and then served to every build from a local OCI layout so that
// no measured build touches the network.
type env struct {
	dir        string
	buildkitd  string
	baseStore  content.Store
	baseDigest string
}

var (
	sharedEnv     *env
	errSharedEnv  error
	sharedEnvOnce sync.Once
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedEnv != nil {
		os.RemoveAll(sharedEnv.dir)
	}
	os.Exit(code)
}

func getEnv(tb testing.TB) *env {
	tb.Helper()
	if runtime.GOOS != "linux" {
		tb.Skip("journey benchmarks need a linux buildkitd")
	}
	if os.Geteuid() != 0 {
		tb.Skip("journey benchmarks start a rootful buildkitd; run the test binary as root")
	}
	sharedEnvOnce.Do(func() { sharedEnv, errSharedEnv = newEnv() })
	if errSharedEnv != nil {
		tb.Fatalf("benchmark setup: %v", errSharedEnv)
	}
	return sharedEnv
}

func newEnv() (*env, error) {
	bin := os.Getenv(envBuildkitd)
	if bin == "" {
		bin = "buildkitd"
	}
	bin, err := exec.LookPath(bin)
	if err != nil {
		return nil, errors.Wrapf(err, "buildkitd binary not found, set %s", envBuildkitd)
	}
	// The directory must be on a filesystem overlayfs can use as an upper
	// layer, so prefer /var/tmp over a possibly tmpfs-backed /tmp.
	parent := os.Getenv(envDir)
	if parent == "" {
		parent = "/var/tmp"
	}
	dir, err := os.MkdirTemp(parent, "buildkit-bench-")
	if err != nil {
		return nil, err
	}
	e := &env{dir: dir, buildkitd: bin}
	if err := e.prepareBase(); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return e, nil
}

// prepareBase builds the base image every journey starts FROM and exports it
// to an OCI layout. It is the only step that pulls from a registry. The image
// is the configured base plus four layers of generated files (about 100MB),
// so that a cold build has layers of realistic size to extract.
func (e *env) prepareBase() error {
	ctxDir := filepath.Join(e.dir, "base-context")
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // deterministic test data
	var df strings.Builder
	df.WriteString("FROM " + baseImage() + "\n")
	for l := range 4 {
		sub := fmt.Sprintf("layer%d", l)
		if err := writeTree(filepath.Join(ctxDir, sub), rng, 1500, 16<<10); err != nil {
			return err
		}
		fmt.Fprintf(&df, "COPY %s /opt/base/%s\n", sub, sub)
	}

	d, _, err := e.startDaemon(filepath.Join(e.dir, "base-root"))
	if err != nil {
		return err
	}
	defer d.remove()

	layout := filepath.Join(e.dir, "base-layout")
	_, err = d.build(context.Background(), buildReq{
		dockerfile: df.String(),
		contextDir: ctxDir,
		rawBase:    true,
		export: &client.ExportEntry{
			Type:      client.ExporterOCI,
			OutputDir: layout,
			Attrs:     map[string]string{"tar": "false"},
		},
	})
	if err != nil {
		return errors.Wrap(err, "building base image")
	}

	raw, err := os.ReadFile(filepath.Join(layout, "index.json"))
	if err != nil {
		return err
	}
	var idx struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return err
	}
	if len(idx.Manifests) != 1 {
		return errors.Errorf("expected one manifest in base layout, found %d", len(idx.Manifests))
	}
	e.baseDigest = idx.Manifests[0].Digest
	e.baseStore, err = contentlocal.NewStore(layout)
	return err
}

func baseImage() string {
	if v := os.Getenv(envBaseImage); v != "" {
		return v
	}
	return defaultBaseImage
}

// daemon is one buildkitd process with its own root directory.
type daemon struct {
	env    *env
	root   string
	cmd    *exec.Cmd
	client *client.Client
	done   chan error
}

// startDaemon starts buildkitd on root, configured the way
// useblacksmith/setup-docker-builder configures it on a runner: OCI worker,
// overlayfs, automatic GC off, one RUN step per CPU, debug logging. It
// returns once the worker answers ListWorkers and reports how long that took.
func (e *env) startDaemon(root string) (*daemon, time.Duration, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, 0, err
	}
	sock := "unix://" + root + ".sock"
	cfg := fmt.Sprintf(`root = %q
[grpc]
  address = [%q]
[worker.oci]
  enabled = true
  gc = false
  max-parallelism = %d
  snapshotter = "overlayfs"
[worker.containerd]
  enabled = false
`, root, sock, runtime.NumCPU())
	cfgPath := root + ".toml"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return nil, 0, err
	}
	logf, err := os.OpenFile(root+".log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, 0, err
	}
	defer logf.Close()

	// The daemon outlives this call and is stopped with SIGTERM, so it is not
	// tied to a cancellable context.
	cmd := exec.CommandContext(context.Background(), e.buildkitd, "--debug", "--config", cfgPath) //nolint:gosec // benchmark runs the binary it is pointed at
	cmd.Stdout = logf
	cmd.Stderr = logf
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	d := &daemon{env: e, root: root, cmd: cmd, done: make(chan error, 1)}
	go func() { d.done <- cmd.Wait() }()

	ctx, cancel := context.WithTimeoutCause(context.Background(), 2*time.Minute, errors.WithStack(context.DeadlineExceeded))
	defer cancel()
	for {
		select {
		case err := <-d.done:
			return nil, 0, errors.Errorf("buildkitd exited during startup (see %s.log): %v", root, err)
		case <-ctx.Done():
			cmd.Process.Kill()
			return nil, 0, errors.Errorf("buildkitd not ready after 2m (see %s.log)", root)
		default:
		}
		// Dial the socket directly before creating the gRPC client: a gRPC
		// client that fails its first connection backs off for a second,
		// which would be measured as daemon startup.
		if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", root+".sock"); err == nil {
			conn.Close()
			c, err := client.New(ctx, sock)
			if err != nil {
				return nil, 0, err
			}
			if ws, err := c.ListWorkers(ctx); err == nil && len(ws) > 0 {
				d.client = c
				return d, time.Since(start), nil
			}
			c.Close()
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// stop sends SIGTERM, as the builder's post step does, and reports how long
// the daemon took to exit.
func (d *daemon) stop() (time.Duration, error) {
	if d.client != nil {
		d.client.Close()
		d.client = nil
	}
	start := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return 0, err
	}
	select {
	case <-d.done:
		return time.Since(start), nil
	case <-time.After(2 * time.Minute):
		d.cmd.Process.Kill()
		<-d.done
		return 0, errors.New("buildkitd did not exit within 2m of SIGTERM")
	}
}

// remove stops the daemon and deletes its root.
func (d *daemon) remove() {
	if d.cmd.ProcessState == nil {
		d.stop()
	}
	os.RemoveAll(d.root)
	for _, ext := range []string{".toml", ".log", ".sock"} {
		os.Remove(d.root + ext)
	}
}

type buildReq struct {
	dockerfile string
	contextDir string
	buildArgs  map[string]string
	export     *client.ExportEntry
	// rawBase skips the benchbase named context; only the base build uses it.
	rawBase bool
}

// buildResult is what one build cost, split the way the fleet's Docker build
// telemetry splits it.
type buildResult struct {
	wall time.Duration
	// stall is wall time during which no vertex was running: the frontend,
	// cache key computation, scheduling, session setup and anything else
	// the daemon does between steps.
	stall time.Duration
	// steps counts dockerfile instruction vertexes; executed is the subset
	// that was not served from cache.
	steps    int
	executed int
}

func (d *daemon) build(ctx context.Context, req buildReq) (buildResult, error) {
	var res buildResult
	dfDir, err := os.MkdirTemp(d.env.dir, "dockerfile-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dfDir)
	if err := os.WriteFile(filepath.Join(dfDir, "Dockerfile"), []byte(req.dockerfile), 0o600); err != nil {
		return res, err
	}
	ctxDir := req.contextDir
	if ctxDir == "" {
		ctxDir = dfDir
	}
	ctxFS, err := fsutil.NewFS(ctxDir)
	if err != nil {
		return res, err
	}
	dfFS, err := fsutil.NewFS(dfDir)
	if err != nil {
		return res, err
	}

	opt := client.SolveOpt{
		Frontend:      "dockerfile.v0",
		FrontendAttrs: map[string]string{"filename": "Dockerfile"},
		LocalMounts:   map[string]fsutil.FS{"context": ctxFS, "dockerfile": dfFS},
	}
	if !req.rawBase {
		opt.FrontendAttrs["context:"+baseStoreName] = "oci-layout://" + baseStoreName + "@" + d.env.baseDigest
		opt.OCIStores = map[string]content.Store{baseStoreName: d.env.baseStore}
	}
	for k, v := range req.buildArgs {
		opt.FrontendAttrs["build-arg:"+k] = v
	}
	if req.export != nil {
		opt.Exports = []client.ExportEntry{*req.export}
	}

	type span struct {
		name               string
		started, completed time.Time
		cached             bool
	}
	spans := map[string]*span{}
	ch := make(chan *client.SolveStatus)
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for st := range ch {
			for _, v := range st.Vertexes {
				s := spans[v.Digest.String()]
				if s == nil {
					s = &span{}
					spans[v.Digest.String()] = s
				}
				s.name = v.Name
				s.cached = s.cached || v.Cached
				if v.Started != nil && (s.started.IsZero() || v.Started.Before(s.started)) {
					s.started = *v.Started
				}
				if v.Completed != nil && v.Completed.After(s.completed) {
					s.completed = *v.Completed
				}
			}
		}
	}()

	start := time.Now()
	_, err = d.client.Solve(ctx, nil, opt, ch)
	end := time.Now()
	<-collected
	if err != nil {
		return res, err
	}

	res.wall = end.Sub(start)
	var active [][2]time.Time
	for _, s := range spans {
		if stepRe.MatchString(s.name) {
			res.steps++
			if !s.cached {
				res.executed++
			}
		}
		if s.started.IsZero() || s.completed.IsZero() {
			continue
		}
		a, b := s.started, s.completed
		if a.Before(start) {
			a = start
		}
		if b.After(end) {
			b = end
		}
		if b.After(a) {
			active = append(active, [2]time.Time{a, b})
		}
	}
	res.stall = res.wall - unionDuration(active)
	return res, nil
}

func unionDuration(spans [][2]time.Time) time.Duration {
	sort.Slice(spans, func(i, j int) bool { return spans[i][0].Before(spans[j][0]) })
	var total time.Duration
	var curStart, curEnd time.Time
	for i, s := range spans {
		if i == 0 || s[0].After(curEnd) {
			total += curEnd.Sub(curStart)
			curStart, curEnd = s[0], s[1]
			continue
		}
		if s[1].After(curEnd) {
			curEnd = s[1]
		}
	}
	return total + curEnd.Sub(curStart)
}

// writeTree fills dir with n files of pseudo-random, partly compressible
// content whose sizes average avgSize bytes.
func writeTree(dir string, rng *rand.Rand, n, avgSize int) error {
	for i := range n {
		p := filepath.Join(dir, fmt.Sprintf("d%02d", i%50), fmt.Sprintf("f%05d.txt", i))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, textBytes(rng, avgSize/2+rng.Intn(avgSize)), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// textBytes returns n bytes drawn from a 64 symbol alphabet, which gzip
// shrinks by about a quarter: closer to real layers than zeros or raw noise.
func textBytes(rng *rand.Rand, n int) []byte {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \n"
	raw := make([]byte, n)
	rng.Read(raw)
	for i, c := range raw {
		raw[i] = alphabet[c&63]
	}
	return raw
}

// report records the per-build medians of a journey. Go's own ns/op covers
// the same timed region as wall-ms but is a mean, so one slow iteration
// shifts it; benchstat can compare either.
func report(b *testing.B, results []buildResult) {
	b.Helper()
	if len(results) == 0 {
		return
	}
	wall := make([]time.Duration, len(results))
	stall := make([]time.Duration, len(results))
	for i, r := range results {
		wall[i], stall[i] = r.wall, r.stall
	}
	b.ReportMetric(ms(median(wall)), "wall-ms")
	b.ReportMetric(ms(median(stall)), "stall-ms")
	b.ReportMetric(float64(results[0].steps), "steps")
	b.ReportMetric(float64(results[0].executed), "executed-steps")
}

func median(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[len(s)/2]
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

// checkWork fails the benchmark when a build did a different amount of work
// from the one the journey describes, so that a number never stands for work
// that was skipped or repeated.
func checkWork(b *testing.B, r buildResult, wantSteps, wantExecuted int) {
	b.Helper()
	if r.steps != wantSteps || r.executed != wantExecuted {
		b.Fatalf("build ran %d steps (%d executed), journey expects %d steps (%d executed)",
			r.steps, r.executed, wantSteps, wantExecuted)
	}
}

func discardExport() *client.ExportEntry {
	return &client.ExportEntry{
		Type: client.ExporterOCI,
		Output: func(map[string]string) (io.WriteCloser, error) {
			return nopCloser{io.Discard}, nil
		},
	}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func dropPageCache() error {
	syscall.Sync()
	return os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0o200)
}
