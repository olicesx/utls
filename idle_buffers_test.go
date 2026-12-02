// Copyright 2026 The utls Authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// This file checks that a connection that has received a full-size record
// does not keep holding the record-sized rawInput buffer, nor a grown hand
// buffer, while it is blocked in Read waiting for the next record. It
// guards the port of Go commit 0d1836382fd04a3cdfb967cc2ee3bba0cc7661ab (crypto/tls: don't pin
// record-sized buffers while blocked in Read).

// idleBuffers is a snapshot of the input buffers a Conn is holding.
type idleBuffers struct {
	rawInput   *bytes.Buffer
	smallInput *bytes.Buffer
	hand       *bytes.Buffer
}

func (s idleBuffers) rawCap() int {
	if s.rawInput == nil {
		return 0
	}
	return s.rawInput.Cap()
}

func (s idleBuffers) handCap() int {
	if s.hand == nil {
		return 0
	}
	return s.hand.Cap()
}

// idleBufferState reports the input buffers c is currently holding. The
// caller must observe the connection under its own locking discipline:
// either with no Read or handshake in flight (optionally under c.in), or
// from the goroutine that is running Read, which holds c.in.
func (c *Conn) idleBufferState() idleBuffers {
	return idleBuffers{
		rawInput:   c.rawInput,
		smallInput: c.smallInput,
		hand:       c.hand,
	}
}

// gateConn is the underlying net.Conn of the side under test. Once armed,
// its next Read reports the connection's buffer state on blocked and then
// waits until release is closed. It is entered exactly when the TLS layer
// is about to block waiting for the next record header, after everything
// that Read does before blocking has been done, so the reported state is
// the state the connection holds while idle.
type gateConn struct {
	net.Conn
	armed   atomic.Bool
	onBlock func() idleBuffers // runs on the Conn's goroutine, under c.in
	blocked chan idleBuffers
	release chan struct{}
}

func newGateConn(conn net.Conn, onBlock func() idleBuffers) *gateConn {
	return &gateConn{
		Conn:    conn,
		onBlock: onBlock,
		blocked: make(chan idleBuffers, 1),
		release: make(chan struct{}),
	}
}

func (g *gateConn) Read(p []byte) (int, error) {
	if g.armed.CompareAndSwap(true, false) {
		g.blocked <- g.onBlock()
		<-g.release
		return 0, io.EOF
	}
	return g.Conn.Read(p)
}

func TestIdleBuffersReleasedWhileBlockedInRead(t *testing.T) {
	for _, side := range []string{"client", "client-chrome", "server"} {
		t.Run(side, func(t *testing.T) {
			var gate *gateConn
			s, peer, c1, c2 := newIdleSide(t, side, func(c net.Conn) net.Conn {
				gate = newGateConn(c, nil)
				return gate
			})
			t.Cleanup(func() {
				// Close the raw ends rather than the TLS connections: a
				// Close on one side would try to send closeNotify and
				// block on the pipe forever, since nothing reads from
				// the peer.
				c1.Close()
				c2.Close()
			})
			writeFullSizeRecord(t, s, peer)

			// With no Read in flight the connection can be inspected
			// under c.in. Having just drained a full-size record, it holds
			// the record-sized buffer; the hand buffer was released when
			// the handshake completed and any buffered post-handshake
			// messages (such as session tickets on the client) were
			// consumed.
			s.conn.in.Lock()
			before := s.conn.idleBufferState()
			s.conn.in.Unlock()
			if before.rawCap() <= maxPlaintext {
				t.Fatalf("rawInput cap = %d after reading a %d-byte record, want a buffer sized for a full record", before.rawCap(), maxPlaintext)
			}
			if before.hand != nil {
				t.Errorf("hand buffer (cap %d) still held after the handshake and buffered post-handshake messages were consumed", before.handCap())
			}

			// Block in Read waiting for the next record. The gate reports
			// the state at the moment the underlying connection is read.
			gate.onBlock = s.conn.idleBufferState
			gate.armed.Store(true)
			readErr := make(chan error, 1)
			go func() {
				_, err := s.tls.Read(make([]byte, 4))
				readErr <- err
			}()

			var at idleBuffers
			select {
			case at = <-gate.blocked:
			case <-time.After(30 * time.Second):
				t.Fatal("timed out waiting for the connection to block waiting for a record")
			}
			t.Logf("blocked in Read: rawInput cap %d (record-sized cap was %d), hand cap %d", at.rawCap(), before.rawCap(), at.handCap())

			if at.rawInput == nil || at.rawInput != at.smallInput {
				t.Errorf("connection blocked in Read is not using its small input buffer: rawInput cap %d", at.rawCap())
			}
			if at.rawInput == before.rawInput {
				t.Errorf("connection blocked in Read is still holding the record-sized rawInput (cap %d)", at.rawCap())
			}
			if at.hand != nil {
				t.Errorf("connection blocked in Read is holding a hand buffer (cap %d)", at.handCap())
			}

			// Let the blocked Read finish; it reports the EOF the gate
			// returned.
			close(gate.release)
			select {
			case err := <-readErr:
				if err != io.EOF {
					t.Errorf("Read error = %v, want io.EOF", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("timed out waiting for the blocked Read to return")
			}
		})
	}
}
