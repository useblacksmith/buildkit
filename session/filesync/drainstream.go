package filesync

import (
	"context"
	"io"
	"sync"

	"github.com/pkg/errors"
	"github.com/tonistiigi/fsutil"
	fstypes "github.com/tonistiigi/fsutil/types"
)

// maxPendingFileRequests is how many file requests drainStream hands to
// fsutil.Send before one of them completes. It must not exceed the capacity
// of the request queue inside fsutil.Send (128), so that Send never blocks on
// that queue.
const maxPendingFileRequests = 64

// sendFS runs fsutil.Send on a stream that keeps reading file requests from
// the peer while Send is busy.
//
// fsutil.Send stops reading requests while its bounded request queue is
// full, and the queue stays full while the stat walker holds the stream in a
// flow-controlled send. A peer whose transport queues window updates behind
// its own blocked request frames (x/net/http2 server, used for sessions)
// then never reopens the window the walker waits for, and both sides wait
// forever. The blocked queue send also ignores cancellation, so Send does not
// return once the peer is gone.
func sendFS(stream Stream, fs fsutil.FS, progress progressCb) error {
	s := newDrainStream(stream)
	return errors.WithStack(fsutil.Send(stream.Context(), s, &failFS{FS: fs, stream: s}, progress))
}

// failFS reports file read errors to the stream. fsutil.Send gives up on a
// file without answering its request when reading fails, so the request
// would stay pending forever.
type failFS struct {
	fsutil.FS
	stream *drainStream
}

func (fs *failFS) Open(p string) (io.ReadCloser, error) {
	f, err := fs.FS.Open(p)
	if err != nil {
		return nil, err
	}
	return &failReader{ReadCloser: f, stream: fs.stream}, nil
}

type failReader struct {
	io.ReadCloser
	stream *drainStream
}

func (r *failReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.stream.fail(err)
	}
	return n, err
}

// drainStream reads packets from the wrapped stream as soon as they arrive
// and buffers them: at most one small request per file the walker has
// announced, more than that is a protocol error. It releases file requests
// to the caller only while fewer than maxPendingFileRequests are in progress.
type drainStream struct {
	Stream

	mu      sync.Mutex
	packets []*fstypes.Packet
	pending int   // file requests released and not yet answered
	stats   int   // files announced to the peer
	reqs    int   // file requests received from the peer
	err     error // receive error, returned once the buffer is empty
	failed  error // send or file read error, returned immediately
	notify  chan struct{}
}

func newDrainStream(stream Stream) *drainStream {
	s := &drainStream{
		Stream: stream,
		notify: make(chan struct{}, 1),
	}
	go s.drain()
	return s
}

func (s *drainStream) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *drainStream) fail(err error) {
	s.mu.Lock()
	if s.failed == nil {
		s.failed = err
	}
	s.mu.Unlock()
	s.wake()
}

func (s *drainStream) drain() {
	done := false // the peer sent its last meaningful packet
	for {
		p := new(fstypes.Packet)
		err := s.Stream.RecvMsg(p)
		if err == nil {
			// Keep reading after the last packet so that late requests from
			// the peer cannot stall the stream; nothing more is buffered.
			if done {
				continue
			}
			switch p.Type {
			case fstypes.PACKET_REQ:
			case fstypes.PACKET_ERR:
				// Not queued behind file requests that may never be released.
				done = true
				s.fail(errors.Errorf("error from receiver: %s", p.Data))
				continue
			case fstypes.PACKET_FIN:
				done = true
			default:
				// Ignored by fsutil.Send; do not buffer.
				continue
			}
		}
		s.mu.Lock()
		if err == nil && p.Type == fstypes.PACKET_REQ {
			// Bound the buffer: a peer can request each announced file once,
			// and a request carries no payload.
			p.Data = nil
			s.reqs++
			if s.reqs > s.stats {
				err = errors.Errorf("received %d file requests for %d files", s.reqs, s.stats)
			}
		}
		if err != nil {
			s.err = err
		} else {
			s.packets = append(s.packets, p)
		}
		s.mu.Unlock()
		s.wake()
		if err != nil {
			return
		}
	}
}

func (s *drainStream) RecvMsg(m any) error {
	dst, ok := m.(*fstypes.Packet)
	if !ok {
		return errors.Errorf("unexpected message type %T", m)
	}
	ctx := s.Context()
	for {
		s.mu.Lock()
		if s.failed != nil {
			s.mu.Unlock()
			return s.failed
		}
		if len(s.packets) > 0 {
			p := s.packets[0]
			isReq := p.Type == fstypes.PACKET_REQ
			if !isReq || s.pending < maxPendingFileRequests {
				s.packets[0] = nil
				s.packets = s.packets[1:]
				if isReq {
					s.pending++
				}
				s.mu.Unlock()
				dst.Type, dst.Stat, dst.ID, dst.Data = p.Type, p.Stat, p.ID, p.Data
				return nil
			}
		} else if s.err != nil {
			s.mu.Unlock()
			return s.err
		}
		s.mu.Unlock()
		select {
		case <-s.notify:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (s *drainStream) SendMsg(m any) error {
	p, ok := m.(*fstypes.Packet)
	if ok && p.Type == fstypes.PACKET_STAT && p.Stat != nil {
		// Counted before sending, so a request for this file cannot arrive first.
		s.mu.Lock()
		s.stats++
		s.mu.Unlock()
	}
	err := s.Stream.SendMsg(m)
	if err != nil {
		s.fail(err)
		return err
	}
	// fsutil.Send answers each file request with data packets followed by one
	// empty data packet.
	if ok && p.Type == fstypes.PACKET_DATA && len(p.Data) == 0 {
		s.mu.Lock()
		s.pending--
		s.mu.Unlock()
		s.wake()
	}
	return nil
}
