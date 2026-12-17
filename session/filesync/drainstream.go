package filesync

import (
	"context"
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
	return errors.WithStack(fsutil.Send(stream.Context(), newDrainStream(stream), fs, progress))
}

// drainStream reads packets from the wrapped stream as soon as they arrive
// and buffers them without bound: at most one small request per file. It
// releases file requests to the caller only while fewer than
// maxPendingFileRequests are in progress.
type drainStream struct {
	Stream

	mu      sync.Mutex
	packets []*fstypes.Packet
	pending int // file requests released and not yet answered
	err     error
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

func (s *drainStream) drain() {
	for {
		p := new(fstypes.Packet)
		err := s.Stream.RecvMsg(p)
		s.mu.Lock()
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
	err := s.Stream.SendMsg(m)
	// fsutil.Send answers each file request with data packets followed by one
	// empty data packet.
	if p, ok := m.(*fstypes.Packet); ok && p.Type == fstypes.PACKET_DATA && len(p.Data) == 0 {
		s.mu.Lock()
		s.pending--
		s.mu.Unlock()
		s.wake()
	}
	return err
}
