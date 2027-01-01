// Copyright 2026 The LibreVDDK contributors
// SPDX-License-Identifier: Apache-2.0

package netdial

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// proxy answers one CONNECT with answer, then echoes; the request it got is
// sent on the channel.
func proxy(t *testing.T, answer string) (string, <-chan *http.Request) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan *http.Request, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		got <- req
		if answer == "" {
			_, _ = io.Copy(io.Discard, r) // never answers
			return
		}
		_, _ = io.WriteString(c, answer)
		_, _ = io.Copy(c, r)
	}()
	return l.Addr().String(), got
}

func use(t *testing.T, value string) {
	t.Helper()
	old := lookupEnv
	lookupEnv = func(string) string { return value }
	t.Cleanup(func() { lookupEnv = old })
}

var dialer = net.Dialer{Timeout: 5 * time.Second}

func TestThroughProxy(t *testing.T) {
	// The host's greeting comes in the same packet as the proxy's answer.
	addr, got := proxy(t, "HTTP/1.1 200 Connection established\r\n\r\n220 hello\r\n")
	use(t, "http://me:secret@"+addr)
	c, err := Dial(context.Background(), dialer, "esx01.lan:902")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := <-got
	if req.Method != http.MethodConnect || req.Host != "esx01.lan:902" {
		t.Errorf("asked for %s %s", req.Method, req.Host)
	}
	if auth := req.Header.Get("Proxy-Authorization"); auth != "Basic bWU6c2VjcmV0" {
		t.Errorf("signed in with %q", auth)
	}
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	want := "220 hello\r\nping"
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
		t.Errorf("read %q, %v; want %q", buf, err, want)
	}
}

func TestRefused(t *testing.T) {
	addr, _ := proxy(t, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 12\r\n\r\nno such host")
	use(t, "http://"+addr)
	_, err := Dial(context.Background(), dialer, "esx01.lan:902")
	if !errors.Is(err, ErrProxy) || !strings.Contains(err.Error(), "esx01.lan:902: 502 Bad Gateway no such host") {
		t.Errorf("got %v", err)
	}
}

func TestNoAnswer(t *testing.T) {
	addr, _ := proxy(t, "")
	use(t, "http://"+addr)
	started := time.Now()
	if _, err := Dial(context.Background(), net.Dialer{Timeout: 200 * time.Millisecond}, "a:1"); !errors.Is(err, ErrProxy) {
		t.Errorf("got %v", err)
	}
	addr, got := proxy(t, "")
	use(t, "http://"+addr)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-got
		cancel()
	}()
	if _, err := Dial(ctx, net.Dialer{Timeout: time.Minute}, "a:1"); !errors.Is(err, ErrProxy) {
		t.Errorf("got %v", err)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestUnusableProxy(t *testing.T) {
	for _, value := range []string{"proxy:8080", "https://u:secret@proxy:1", "http://proxy", "http://:80"} {
		use(t, value)
		_, err := Dial(context.Background(), dialer, "a:1")
		if !errors.Is(err, ErrProxy) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: got %v", value, err)
		}
	}
}

func TestDirect(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	use(t, "")
	c, err := Dial(context.Background(), dialer, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
