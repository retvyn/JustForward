package sni

import (
	"net"
	"testing"
)

func TestSNIClientConnEmptyWriteDoesNotPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sc := &sniClientConn{
		Conn: c2,
		host: "sni.example.com",
	}
	// Empty write with non-empty host previously panicked with index out of range on p[0].
	go func() {
		buf := make([]byte, 16)
		for {
			if _, err := c1.Read(buf); err != nil {
				return
			}
		}
	}()
	if n, err := sc.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := sc.Write([]byte{}); err != nil || n != 0 {
		t.Fatalf("Write([]byte{}) = (%d, %v), want (0, nil)", n, err)
	}
}
