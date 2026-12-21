package bboltcachestorage

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/buildkit/solver"
	"github.com/moby/buildkit/solver/testutil"
	digest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

func TestBoltCacheStorage(t *testing.T) {
	testutil.RunCacheStorageTests(t, func() solver.CacheKeyStorage {
		tmpDir := t.TempDir()

		st, err := NewStore(filepath.Join(tmpDir, "cache.db"))
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, st.Close())
		})

		return st
	})
}

func newTestStore(t testing.TB) *Store {
	st, err := NewStore(filepath.Join(t.TempDir(), "cache.db"))
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

// fillStore adds n results, each under its own key, with fanout keys linked
// from each parent key.
func fillStore(t testing.TB, st *Store, n, fanout int) []string {
	ids := make([]string, n)
	for i := range n {
		key, res := fmt.Sprintf("key%d", i), fmt.Sprintf("result%d", i)
		require.NoError(t, st.AddResult(key, solver.CacheResult{ID: res, CreatedAt: time.Now()}))
		require.NoError(t, st.AddLink(fmt.Sprintf("root%d", i/fanout), solver.CacheInfoLink{Digest: digest.FromString(key)}, key))
		ids[i] = res
	}
	return ids
}

func TestReleaseBatch(t *testing.T) {
	st := newTestStore(t)
	ids := fillStore(t, st, 10, 10)

	require.NoError(t, st.ReleaseBatch(nil))
	require.NoError(t, st.ReleaseBatch(append([]string{"missing"}, ids[:9]...)))

	for i := range 9 {
		require.False(t, st.Exists(fmt.Sprintf("key%d", i)))
		require.NoError(t, st.WalkIDsByResult(ids[i], func(string) error {
			return errors.New("released result still indexed")
		}))
	}
	require.True(t, st.Exists("key9"))
	_, err := st.Load("key9", ids[9])
	require.NoError(t, err)
	require.True(t, st.Exists("root0"))

	require.NoError(t, st.ReleaseBatch(ids[9:]))
	require.False(t, st.Exists("key9"))
	require.False(t, st.Exists("root0"))
}

func benchmarkRelease(b *testing.B, batch bool) {
	const n = 50000
	for b.Loop() {
		b.StopTimer()
		st := newTestStore(b)
		ids := fillStore(b, st, n, 10)
		b.StartTimer()
		if batch {
			require.NoError(b, st.ReleaseBatch(ids))
		} else {
			for _, id := range ids {
				require.NoError(b, st.Release(id))
			}
		}
	}
}

func BenchmarkReleaseSingle(b *testing.B) { benchmarkRelease(b, false) }
func BenchmarkReleaseBatch(b *testing.B)  { benchmarkRelease(b, true) }
