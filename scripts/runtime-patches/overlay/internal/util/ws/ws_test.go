package ws

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSBufferDefaultsAndWriteBufferPool(t *testing.T) {
	if DefaultReadBufferSize != 64*1024 || DefaultWriteBufferSize != 64*1024 {
		t.Fatalf("expected 64 KiB defaults, got read=%d write=%d", DefaultReadBufferSize, DefaultWriteBufferSize)
	}
	if got := BufferSize(0, DefaultReadBufferSize); got != 64*1024 {
		t.Fatalf("BufferSize(0) = %d, want 65536", got)
	}
	if got := BufferSize(-1, DefaultWriteBufferSize); got != 64*1024 {
		t.Fatalf("BufferSize(-1) = %d, want 65536", got)
	}
	if got := BufferSize(16*1024, DefaultWriteBufferSize); got != 16*1024 {
		t.Fatalf("BufferSize(16384) = %d, want 16384", got)
	}

	pDefault1 := WriteBufferPool(0)
	pDefault2 := WriteBufferPool(DefaultWriteBufferSize)
	if pDefault1 == nil || pDefault1 != pDefault2 {
		t.Fatal("default WriteBufferPool must return shared non-nil pool")
	}

	pCustom1 := WriteBufferPool(16 * 1024)
	pCustom2 := WriteBufferPool(16 * 1024)
	if pCustom1 == nil || pCustom1 != pCustom2 {
		t.Fatal("custom-sized WriteBufferPool must share pool for identical size")
	}
	if pCustom1 == pDefault1 {
		t.Fatal("custom-sized WriteBufferPool must not collide with default 64 KiB pool")
	}
}

func BenchmarkWSFraming64KiBStream(b *testing.B) {
	upgrader := websocket.Upgrader{
		ReadBufferSize:  BufferSize(0, DefaultReadBufferSize),
		WriteBufferSize: BufferSize(0, DefaultWriteBufferSize),
		WriteBufferPool: WriteBufferPool(DefaultWriteBufferSize),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := Conn(raw)
		defer c.Close()
		buf := make([]byte, 64*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	dialer := websocket.Dialer{
		ReadBufferSize:  BufferSize(0, DefaultReadBufferSize),
		WriteBufferSize: BufferSize(0, DefaultWriteBufferSize),
		WriteBufferPool: WriteBufferPool(DefaultWriteBufferSize),
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	raw, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		b.Fatal(err)
	}
	c := Conn(raw)
	defer c.Close()

	chunk := bytes.Repeat([]byte("W"), 64*1024)
	recv := make([]byte, len(chunk))
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(chunk); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(c, recv); err != nil {
			b.Fatal(err)
		}
	}
}

func TestWSSetReadDeadlineDoesNotStallBehindWriteLock(t *testing.T) {
	upgrader := websocket.Upgrader{
		ReadBufferSize:  BufferSize(0, DefaultReadBufferSize),
		WriteBufferSize: BufferSize(0, DefaultWriteBufferSize),
		WriteBufferPool: WriteBufferPool(DefaultWriteBufferSize),
	}
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer raw.Close()
		<-done
	}))
	defer close(done)
	defer srv.Close()

	dialer := websocket.Dialer{
		ReadBufferSize:  BufferSize(0, DefaultReadBufferSize),
		WriteBufferSize: BufferSize(0, DefaultWriteBufferSize),
		WriteBufferPool: WriteBufferPool(DefaultWriteBufferSize),
	}
	raw, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	wc := Conn(raw).(*websocketConn)
	defer wc.Close()

	// Simulate an in-flight blocked WriteMessage holding wc.mux.
	wc.mux.Lock()
	defer wc.mux.Unlock()

	deadlineSet := make(chan error, 1)
	go func() {
		deadlineSet <- wc.SetReadDeadline(time.Now().Add(time.Second))
	}()

	select {
	case err := <-deadlineSet:
		if err != nil {
			t.Fatalf("SetReadDeadline failed: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetReadDeadline blocked behind websocketConn write mutex")
	}
}
