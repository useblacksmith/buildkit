package filesync

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tonistiigi/fsutil"
	fstypes "github.com/tonistiigi/fsutil/types"
)

// stallPeer mimics a receiver whose transport cannot accept more packets
// from the sender while its own file requests are unread: it requests every
// regular file as soon as its stat arrives, and after gateAfter stats it
// holds each sender packet until all requests issued so far were consumed.
type stallPeer struct {
	ctx       context.Context
	gateAfter int
	blockSend bool // after gateAfter stats, hold sender packets until cancellation

	mu       sync.Mutex
	cond     *sync.Cond
	pending  []*fstypes.Packet // requests not yet read by the sender
	stats    int
	nextID   uint32
	want     int
	got      int
	walkDone bool
	walked   chan struct{} // closed when the sender finished its walk
	finQueue bool
	finRecv  bool
}

func newStallPeer(ctx context.Context, gateAfter int) *stallPeer {
	p := &stallPeer{ctx: ctx, gateAfter: gateAfter, walked: make(chan struct{})}
	p.cond = sync.NewCond(&p.mu)
	context.AfterFunc(ctx, func() {
		p.mu.Lock()
		p.cond.Broadcast()
		p.mu.Unlock()
	})
	return p
}

func (p *stallPeer) Context() context.Context { return p.ctx }

func (p *stallPeer) SendMsg(m any) error {
	pkt := m.(*fstypes.Packet)
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.stats >= p.gateAfter && (p.blockSend || len(p.pending) > 0) && p.ctx.Err() == nil {
		p.cond.Wait()
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	switch pkt.Type {
	case fstypes.PACKET_STAT:
		if pkt.Stat == nil {
			p.walkDone = true
			close(p.walked)
			p.maybeFin()
			break
		}
		p.stats++
		id := p.nextID
		p.nextID++
		if os.FileMode(pkt.Stat.Mode).IsRegular() {
			p.want++
			p.pending = append(p.pending, &fstypes.Packet{Type: fstypes.PACKET_REQ, ID: id})
		}
	case fstypes.PACKET_DATA:
		if len(pkt.Data) == 0 {
			p.got++
			p.maybeFin()
		}
	case fstypes.PACKET_FIN:
		p.finRecv = true
	}
	p.cond.Broadcast()
	return nil
}

// maybeFin queues the final packet once the walk has ended and every
// requested file was delivered. Called with p.mu held.
func (p *stallPeer) maybeFin() {
	if p.walkDone && !p.finQueue && p.got == p.want {
		p.finQueue = true
		p.pending = append(p.pending, &fstypes.Packet{Type: fstypes.PACKET_FIN})
	}
}

func (p *stallPeer) RecvMsg(m any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.pending) == 0 && !p.finRecv && p.ctx.Err() == nil {
		p.cond.Wait()
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if len(p.pending) == 0 {
		return io.EOF
	}
	src := p.pending[0]
	p.pending = p.pending[1:]
	dst := m.(*fstypes.Packet)
	dst.Type, dst.ID = src.Type, src.ID
	p.cond.Broadcast()
	return nil
}

func manyFilesFS(t *testing.T, n int) fsutil.FS {
	t.Helper()
	dir := t.TempDir()
	for i := range n {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "f"+strconv.Itoa(i)), []byte("x"), 0600))
	}
	fs, err := fsutil.NewFS(dir)
	require.NoError(t, err)
	return fs
}

// lateDataFS delays file reads until the walk has ended, like file data read
// from a cold disk falling behind the metadata walk.
type lateDataFS struct {
	fsutil.FS
	peer *stallPeer
}

func (fs *lateDataFS) Open(p string) (io.ReadCloser, error) {
	select {
	case <-fs.peer.walked:
	case <-fs.peer.ctx.Done():
		return nil, fs.peer.ctx.Err()
	}
	return fs.FS.Open(p)
}

// More files than the sender's request queue (128) plus its 4 workers, so
// the sender stops reading requests while the walker is still gated.
const stallFiles = 2000

func TestSendFSDrainsRequests(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 30*time.Second, errors.New("test timed out"))
	defer cancel()

	peer := newStallPeer(ctx, stallFiles-10)
	require.NoError(t, sendFS(peer, &lateDataFS{FS: manyFilesFS(t, stallFiles), peer: peer}, nil))
	require.Equal(t, stallFiles, peer.got)
	require.True(t, peer.finRecv)
}

// TestSendStallsWithoutDrain documents the stall that sendFS works around.
func TestSendStallsWithoutDrain(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), time.Second, errors.New("test timed out"))
	defer cancel()

	peer := newStallPeer(ctx, stallFiles-10)
	fs := &lateDataFS{FS: manyFilesFS(t, stallFiles), peer: peer}
	done := make(chan error, 1)
	go func() {
		done <- fsutil.Send(ctx, peer, fs, nil)
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		// fsutil.Send stays blocked on its request queue after cancellation.
	}
	require.Less(t, peer.got, stallFiles)
}

func TestSendFSReturnsAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	// The peer stops accepting packets near the end of the walk, with far
	// more file requests issued than the sender can queue.
	peer := newStallPeer(ctx, stallFiles-10)
	peer.blockSend = true

	cause := errors.New("client went away")
	time.AfterFunc(500*time.Millisecond, func() { cancel(cause) })

	fs := &lateDataFS{FS: manyFilesFS(t, stallFiles), peer: peer}
	done := make(chan error, 1)
	go func() {
		done <- sendFS(peer, fs, nil)
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("sendFS did not return after cancellation")
	}
}

// floodPeer sends file requests without end and ignores what it receives.
type floodPeer struct {
	ctx context.Context
}

func (p *floodPeer) Context() context.Context { return p.ctx }

func (p *floodPeer) SendMsg(any) error { return p.ctx.Err() }

func (p *floodPeer) RecvMsg(m any) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	pkt := m.(*fstypes.Packet)
	pkt.Type = fstypes.PACKET_REQ
	pkt.Data = make([]byte, 1024)
	return nil
}

func TestSendFSRejectsExcessRequests(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 30*time.Second, errors.New("test timed out"))
	defer cancel()

	err := sendFS(&floodPeer{ctx: ctx}, manyFilesFS(t, 10), nil)
	// Either the request count or a repeated file ID is rejected.
	require.Error(t, err)
	require.NoError(t, context.Cause(ctx))
}

// badReadFS fails every file read, late enough that the sender has taken
// as many file requests as it is allowed to.
type badReadFS struct {
	fsutil.FS
}

func (fs *badReadFS) Open(p string) (io.ReadCloser, error) {
	f, err := fs.FS.Open(p)
	if err != nil {
		return nil, err
	}
	return &badReader{ReadCloser: f}, nil
}

type badReader struct {
	io.ReadCloser
}

func (r *badReader) Read([]byte) (int, error) {
	time.Sleep(300 * time.Millisecond)
	return 0, errors.New("bad sector")
}

func TestSendFSReturnsFileReadError(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 30*time.Second, errors.New("test timed out"))
	defer cancel()

	// Never gated: the peer requests every file and waits for data.
	peer := newStallPeer(ctx, stallFiles+1)
	start := time.Now()
	err := sendFS(peer, &badReadFS{FS: manyFilesFS(t, stallFiles)}, nil)
	require.ErrorContains(t, err, "bad sector")
	require.Less(t, time.Since(start), 10*time.Second)
}

// errPeer requests every file, then reports an error and shortly after
// closes the stream.
type errPeer struct {
	ctx context.Context

	mu      sync.Mutex
	nextID  uint32
	pending []*fstypes.Packet
	notify  chan struct{}
	closed  chan struct{}
}

func (p *errPeer) Context() context.Context { return p.ctx }

func (p *errPeer) SendMsg(m any) error {
	pkt := m.(*fstypes.Packet)
	select {
	case <-p.closed:
		return io.ErrClosedPipe
	default:
	}
	if pkt.Type != fstypes.PACKET_STAT || pkt.Stat == nil {
		return nil
	}
	p.mu.Lock()
	p.pending = append(p.pending, &fstypes.Packet{Type: fstypes.PACKET_REQ, ID: p.nextID})
	p.nextID++
	if p.nextID == stallFiles {
		p.pending = append(p.pending, &fstypes.Packet{Type: fstypes.PACKET_ERR, Data: []byte("disk full")})
	}
	p.mu.Unlock()
	select {
	case p.notify <- struct{}{}:
	default:
	}
	return nil
}

func (p *errPeer) RecvMsg(m any) error {
	for {
		p.mu.Lock()
		if len(p.pending) > 0 {
			pkt := p.pending[0]
			p.pending = p.pending[1:]
			p.mu.Unlock()
			dst := m.(*fstypes.Packet)
			dst.Type, dst.ID, dst.Data = pkt.Type, pkt.ID, pkt.Data
			if pkt.Type == fstypes.PACKET_ERR {
				time.AfterFunc(500*time.Millisecond, func() { close(p.closed) })
			}
			return nil
		}
		p.mu.Unlock()
		select {
		case <-p.notify:
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
}

// stuckFS blocks file opens until the peer closed the stream.
type stuckFS struct {
	fsutil.FS
	peer *errPeer
}

func (fs *stuckFS) Open(string) (io.ReadCloser, error) {
	select {
	case <-fs.peer.closed:
	case <-fs.peer.ctx.Done():
	}
	return nil, io.ErrClosedPipe
}

func TestSendFSReturnsReceiverError(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 30*time.Second, errors.New("test timed out"))
	defer cancel()

	peer := &errPeer{ctx: ctx, notify: make(chan struct{}, 1), closed: make(chan struct{})}
	fs := &stuckFS{FS: manyFilesFS(t, stallFiles), peer: peer}
	done := make(chan error, 1)
	go func() {
		done <- sendFS(peer, fs, nil)
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "disk full")
	case <-time.After(10 * time.Second):
		t.Fatal("sendFS did not return the receiver error")
	}
}
