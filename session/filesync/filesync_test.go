package filesync

import (
	"context"
	"io"
	gofs "io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/testutil"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tonistiigi/fsutil"
	"golang.org/x/sync/errgroup"
)

func TestFileSyncIncludePatterns(t *testing.T) {
	ctx := t.Context()
	t.Parallel()

	tmpDir := t.TempDir()
	tmpFS, err := fsutil.NewFS(tmpDir)
	require.NoError(t, err)
	destDir := t.TempDir()

	err = os.WriteFile(filepath.Join(tmpDir, "foo"), []byte("content1"), 0600)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(tmpDir, "bar"), []byte("content2"), 0600)
	require.NoError(t, err)

	s, err := session.NewSession(ctx, "bar")
	require.NoError(t, err)

	m, err := session.NewManager()
	require.NoError(t, err)

	fs := NewFSSyncProvider(StaticDirSource{"test0": tmpFS})
	s.Allow(fs)

	dialer := session.Dialer(testutil.TestStream(testutil.Handler(m.HandleConn)))

	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		return s.Run(ctx, dialer)
	})

	g.Go(func() (reterr error) {
		defer func() {
			err := s.Close()
			if reterr == nil {
				reterr = err
			}
		}()

		c, err := m.Get(ctx, s.ID(), false)
		if err != nil {
			return err
		}
		if err := FSSync(ctx, c, FSSendRequestOpt{
			Name:            "test0",
			DestDir:         destDir,
			IncludePatterns: []string{"ba*"},
		}); err != nil {
			return err
		}

		if _, err := os.ReadFile(filepath.Join(destDir, "foo")); err == nil {
			return errors.Errorf("expected error reading foo")
		}

		dt, err := os.ReadFile(filepath.Join(destDir, "bar"))
		if err != nil {
			return err
		}
		assert.Equal(t, "content2", string(dt))
		return nil
	})

	err = g.Wait()
	require.NoError(t, err)
}

// walkFirstFS delays file reads until the walk has ended, like file data
// read from a cold disk falling behind the metadata walk.
type walkFirstFS struct {
	fsutil.FS
	walked chan struct{}
}

func (fs *walkFirstFS) Walk(ctx context.Context, target string, fn gofs.WalkDirFunc) error {
	defer close(fs.walked)
	return fs.FS.Walk(ctx, target, fn)
}

func (fs *walkFirstFS) Open(p string) (io.ReadCloser, error) {
	<-fs.walked
	return fs.FS.Open(p)
}

// A local export where the receiver has requested far more files than the
// sender has started to send must complete (moby/buildkit#2950).
func TestCopyToCallerManySmallFiles(t *testing.T) {
	const files = 80000

	ctx, cancel := context.WithTimeoutCause(t.Context(), 2*time.Minute, errors.New("export did not finish"))
	defer cancel()

	srcDir := t.TempDir()
	for i := range files {
		require.NoError(t, os.WriteFile(filepath.Join(srcDir, "f"+strconv.Itoa(i)), []byte("x"), 0600))
	}
	srcFS, err := fsutil.NewFS(srcDir)
	require.NoError(t, err)
	destDir := t.TempDir()

	s, err := session.NewSession(ctx, "foo")
	require.NoError(t, err)

	m, err := session.NewManager()
	require.NoError(t, err)

	s.Allow(NewFSSyncTarget(WithFSSyncDir(0, destDir)))

	dialer := session.Dialer(testutil.TestStream(testutil.Handler(m.HandleConn)))

	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		return s.Run(ctx, dialer)
	})

	g.Go(func() (reterr error) {
		defer func() {
			err := s.Close()
			if reterr == nil {
				reterr = err
			}
		}()

		c, err := m.Get(ctx, s.ID(), false)
		if err != nil {
			return err
		}
		return CopyToCaller(ctx, &walkFirstFS{FS: srcFS, walked: make(chan struct{})}, 0, c, nil)
	})

	require.NoError(t, g.Wait())

	entries, err := os.ReadDir(destDir)
	require.NoError(t, err)
	require.Len(t, entries, files)
}
