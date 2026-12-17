//go:build !windows

package filesync

import (
	"github.com/tonistiigi/fsutil"
)

func sendDiffCopy(stream Stream, fs fsutil.FS, progress progressCb) error {
	return sendFS(stream, fs, progress)
}
