// Package stream joins the two halves of a support session.
package stream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// linger is how long the other direction may still finish after one has ended.
const linger = 2 * time.Second

// Conn is a connection whose first bytes are already in a buffer.
type Conn struct {
	net.Conn
	R *bufio.Reader
}

func (c Conn) Read(p []byte) (int, error) { return c.R.Read(p) }

// CloseWrite tells the other side that nothing more will come.
func (c Conn) CloseWrite() error { return closeWrite(c.Conn) }

func closeWrite(w any) error {
	if h, ok := w.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return nil
}

// Join copies in both directions until one of them ends or ctx does, and closes
// both sides. It returns the bytes that came from each.
func Join(ctx context.Context, a, b io.ReadWriteCloser) (fromA, fromB int64) {
	var counted [2]atomic.Int64
	shut := func() {
		a.Close()
		b.Close()
	}
	defer shut()
	defer context.AfterFunc(ctx, shut)()
	done := make(chan struct{}, 2)
	pass := func(to io.Writer, from io.Reader, n *atomic.Int64) {
		buf := make([]byte, 32<<10)
		for {
			k, err := from.Read(buf)
			if k > 0 {
				if _, werr := to.Write(buf[:k]); werr != nil {
					break
				}
				n.Add(int64(k))
			}
			if err != nil {
				break
			}
		}
		_ = closeWrite(to)
		done <- struct{}{}
	}
	go pass(b, a, &counted[0])
	go pass(a, b, &counted[1])
	<-done
	// A read from a terminal or a pipe may never return, so nobody waits for it.
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(linger):
	}
	return counted[0].Load(), counted[1].Load()
}

// Line reads one short line and leaves everything after it in the reader.
func Line(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(out)+len(part) > limit {
			return nil, errors.New("редът е твърде дълъг")
		}
		out = append(out, part...)
		if err == nil {
			return out[:len(out)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && len(out) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}
