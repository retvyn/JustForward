package net

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func BenchmarkPipeBufferedTCP1MiB(b *testing.B) {
	payload := bytes.Repeat([]byte("P"), 1<<20)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		ln1, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		ln2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			ln1.Close()
			b.Fatal(err)
		}

		s1Ch := make(chan net.Conn, 1)
		go func() {
			if c, e := ln1.Accept(); e == nil {
				s1Ch <- c
			}
		}()
		c1, err := net.Dial("tcp", ln1.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		s1 := <-s1Ch

		u2Ch := make(chan net.Conn, 1)
		go func() {
			if c, e := ln2.Accept(); e == nil {
				u2Ch <- c
			}
		}()
		u1, err := net.Dial("tcp", ln2.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		u2 := <-u2Ch

		pipeDone := make(chan error, 1)
		go func() {
			pipeDone <- Pipe(context.Background(), s1, u1, WithReadTimeout(30*time.Second))
		}()

		drainDone := make(chan int64, 1)
		go func() {
			n, _ := io.Copy(io.Discard, u2)
			_ = u2.(*net.TCPConn).CloseWrite()
			drainDone <- n
		}()

		if _, err := c1.Write(payload); err != nil {
			b.Fatal(err)
		}
		_ = c1.(*net.TCPConn).CloseWrite()
		n := <-drainDone
		if err := <-pipeDone; err != nil {
			b.Fatal(err)
		}
		if n != int64(len(payload)) {
			b.Fatalf("transferred %d bytes, want %d", n, len(payload))
		}
		c1.Close()
		s1.Close()
		u1.Close()
		u2.Close()
		ln1.Close()
		ln2.Close()
	}
}

func BenchmarkPipeHalfReadTimeoutSteadyChunks(b *testing.B) {
	// Persistent pair of connections streaming 64 KiB chunks with WithReadTimeout enabled
	// so we directly measure steady-state copy + throttled SetReadDeadline overhead.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln2.Close()

	s1Ch := make(chan net.Conn, 1)
	go func() {
		if c, e := ln1.Accept(); e == nil {
			s1Ch <- c
		}
	}()
	c1, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c1.Close()
	s1 := <-s1Ch
	defer s1.Close()

	u2Ch := make(chan net.Conn, 1)
	go func() {
		if c, e := ln2.Accept(); e == nil {
			u2Ch <- c
		}
	}()
	u1, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer u1.Close()
	u2 := <-u2Ch
	defer u2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- Pipe(ctx, s1, u1, WithReadTimeout(30*time.Second))
	}()

	chunk := bytes.Repeat([]byte("C"), 64*1024)
	recv := make([]byte, len(chunk))
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := c1.Write(chunk); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(u2, recv); err != nil {
			b.Fatal(err)
		}
	}

	b.StopTimer()
	cancel()
	_ = c1.Close()
	_ = u2.Close()
	<-pipeDone
}
