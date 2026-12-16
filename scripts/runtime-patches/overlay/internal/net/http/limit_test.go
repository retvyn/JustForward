package http

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHeaderLimitReaderRejectsOversizedHeadersAndAllowsLargeBody(t *testing.T) {
	// 1. Oversized header (>64 KiB) must fail fast with ErrHeaderTooLarge.
	hugeHeader := "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: " +
		strings.Repeat("a", DefaultMaxHeaderBytes+1024) + "\r\n\r\n"
	lr := NewHeaderLimitReader(strings.NewReader(hugeHeader), DefaultMaxHeaderBytes)
	br := bufio.NewReader(lr)
	if _, err := http.ReadRequest(br); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("oversized header err = %v, want ErrHeaderTooLarge", err)
	}

	// 2. Normal header + >64 KiB POST body must succeed once SetUnlimited is called.
	body := bytes.Repeat([]byte("B"), DefaultMaxHeaderBytes+32768)
	var raw bytes.Buffer
	raw.WriteString("POST http://example.com/upload HTTP/1.1\r\n")
	raw.WriteString("Host: example.com\r\n")
	raw.WriteString("Content-Length: 98304\r\n\r\n")
	raw.Write(body)

	lr2 := NewHeaderLimitReader(&raw, DefaultMaxHeaderBytes)
	br2 := bufio.NewReader(lr2)
	req, err := http.ReadRequest(br2)
	lr2.SetUnlimited()
	if err != nil {
		t.Fatalf("valid request read failed: %v", err)
	}
	got, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		t.Fatalf("read large body failed: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body mismatch: got %d bytes, want %d", len(got), len(body))
	}

	// 3. ResetLimit re-arms cap for subsequent keep-alive request headers.
	lr2.ResetLimit(128)
	if _, err := lr2.Read(make([]byte, 256)); err != io.EOF {
		// underlying bytes.Buffer is at EOF, verify limit re-armed via fresh reader
		t.Fatalf("unexpected err on drained reader: %v", err)
	}
	lr3 := NewHeaderLimitReader(strings.NewReader("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nX-Big: "+strings.Repeat("z", 256)+"\r\n\r\n"), 128)
	br3 := bufio.NewReader(lr3)
	if _, err := http.ReadRequest(br3); err != nil {
		t.Fatalf("first keep-alive request failed: %v", err)
	}
	lr3.SetUnlimited()
	lr3.ResetLimit(128)
	if _, err := http.ReadRequest(br3); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("second oversized keep-alive request err = %v, want ErrHeaderTooLarge", err)
	}
}
