// Copyright 2026 The utls Authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
)

// idleTLSConn is the side under test as the application sees it. UConn
// overrides Handshake and Read, so the methods must be called through
// the *UConn, not through the embedded *Conn.
type idleTLSConn interface {
	Handshake() error
	Read(p []byte) (int, error)
}

// idleSide is the side under test: tls is the *Conn or *UConn as the
// application sees it, and conn is its embedded *Conn.
type idleSide struct {
	tls  idleTLSConn
	conn *Conn
}

// newIdleSide returns the side under test and its utls peer after a TLS 1.3
// handshake over net.Pipe. side is "client", "client-chrome"
// (HelloChrome_Auto fingerprint) or "server". wrap, if non-nil, wraps the
// transport of the side under test. The raw ends are handed back so that
// callers can unblock the connections when done.
//
// This helper only uses exported API (plus the package's testConfig), so
// that this file can be copied onto an unpatched checkout and used for
// before/after comparisons.
func newIdleSide(t *testing.T, side string, wrap func(net.Conn) net.Conn) (s idleSide, peer *Conn, rawSide, rawPeer net.Conn) {
	t.Helper()

	clientConfig := testConfig.Clone()
	clientConfig.MinVersion = VersionTLS13
	clientConfig.MaxVersion = VersionTLS13
	serverConfig := testConfig.Clone()
	serverConfig.MinVersion = VersionTLS13
	serverConfig.MaxVersion = VersionTLS13
	// Dynamic record sizing starts with small records and only reaches
	// maxPlaintext after many packets; the peer must be able to emit a
	// single full-size record.
	clientConfig.DynamicRecordSizingDisabled = true
	serverConfig.DynamicRecordSizingDisabled = true

	rawSide, rawPeer = net.Pipe()
	if wrap != nil {
		rawSide = wrap(rawSide)
	}
	var p *Conn
	switch side {
	case "client":
		s = idleSide{tls: Client(rawSide, clientConfig)}
		s.conn = s.tls.(*Conn)
		p = Server(rawPeer, serverConfig)
	case "client-chrome":
		u := UClient(rawSide, clientConfig, HelloChrome_Auto)
		s = idleSide{tls: u, conn: u.Conn}
		p = Server(rawPeer, serverConfig)
	case "server":
		s = idleSide{tls: Server(rawSide, serverConfig)}
		s.conn = s.tls.(*Conn)
		p = Client(rawPeer, clientConfig)
	default:
		t.Fatalf("unknown side %q", side)
	}

	errc := make(chan error, 2)
	go func() { errc <- s.tls.Handshake() }()
	go func() { errc <- p.Handshake() }()
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
	}
	if v := s.conn.ConnectionState().Version; v != VersionTLS13 {
		t.Fatalf("negotiated version %x, want %x", v, VersionTLS13)
	}
	return s, p, rawSide, rawPeer
}

// writeFullSizeRecord has peer send a single maximum-size application-data
// record, which s reads completely.
func writeFullSizeRecord(t *testing.T, s idleSide, peer *Conn) {
	t.Helper()
	writeErr := make(chan error, 1)
	go func() {
		_, err := peer.Write(bytes.Repeat([]byte("x"), maxPlaintext))
		writeErr <- err
	}()
	buf := make([]byte, maxPlaintext)
	if _, err := io.ReadFull(s.tls, buf); err != nil {
		t.Fatalf("reading %d-byte record: %v", maxPlaintext, err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("writing %d-byte record: %v", maxPlaintext, err)
	}
}

// newIdleBlockedSide returns a TLS 1.3 connection of the given side that has
// received a full-size record and is now blocked in Read waiting for the
// next one, like an idle proxied connection, along with its raw transports.
// The peer is not returned: nothing references it any more, so it is garbage
// and a measurement covers only the side under test. wait blocks until the
// blocked Read has returned, which happens once the transports are closed.
func newIdleBlockedSide(t *testing.T, side string) (conn *Conn, rawSide, rawPeer net.Conn, wait func()) {
	t.Helper()
	s, peer, rawSide, rawPeer := newIdleSide(t, side, nil)
	writeFullSizeRecord(t, s, peer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.tls.Read(make([]byte, 4))
	}()
	return s.conn, rawSide, rawPeer, func() { <-done }
}

// idleSides are the connection roles measured by TestIdleConnectionHeap.
var idleSides = []string{"client", "client-chrome", "server"}

// settleHeap runs enough GC cycles for unreachable objects, including
// buffers parked in sync.Pool per-P caches, to be released before
// ReadMemStats is called.
func settleHeap() {
	for range 3 {
		runtime.GC()
	}
}

// TestIdleConnectionHeap reports heap bytes per idle TLS 1.3 connection that
// has received a full-size record and is blocked in Read waiting for the
// next one. It creates a thousand connections, so it only runs when
// UTLS_IDLE_HEAP is set:
//
//	UTLS_IDLE_HEAP=1 go test -run TestIdleConnectionHeap -v .
func TestIdleConnectionHeap(t *testing.T) {
	if os.Getenv("UTLS_IDLE_HEAP") == "" {
		t.Skip("set UTLS_IDLE_HEAP=1 to measure the heap usage of idle connections")
	}

	const n = 1000
	for _, side := range idleSides {
		t.Run(side, func(t *testing.T) {
			settleHeap()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)

			// Keep the sides under test (and their transports, so they
			// can be unblocked) alive until they have been measured.
			conns := make([]*Conn, 0, n)
			raws := make([]net.Conn, 0, 2*n)
			waits := make([]func(), 0, n)
			for range n {
				conn, rawSide, rawPeer, wait := newIdleBlockedSide(t, side)
				conns = append(conns, conn)
				raws = append(raws, rawSide, rawPeer)
				waits = append(waits, wait)
			}

			settleHeap()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			alloc := float64(after.HeapAlloc-before.HeapAlloc) / n
			inuse := float64(after.HeapInuse-before.HeapInuse) / n
			t.Logf("%d idle TLS 1.3 %s connections blocked in Read after a 16 KiB record: HeapAlloc %.0f B/conn, HeapInuse %.0f B/conn",
				n, side, alloc, inuse)

			// Unblock the readers by closing the raw transports. Closing
			// the TLS connections instead would try to send closeNotify
			// and block forever, since nothing reads from the peers.
			for _, r := range raws {
				r.Close()
			}
			for _, wait := range waits {
				wait()
			}
			runtime.KeepAlive(conns)
		})
	}
}
