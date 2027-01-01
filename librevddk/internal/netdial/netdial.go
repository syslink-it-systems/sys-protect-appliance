// Copyright 2026 The LibreVDDK contributors
// SPDX-License-Identifier: Apache-2.0

// Package netdial opens the library's connections to vCenter and the ESXi
// hosts: directly, or through the HTTP proxy named in OPENVIX_PROXY, for a
// network this machine does not reach itself. The proxy is asked with CONNECT
// for each address as the library knows it, so names are resolved where the
// proxy is and certificates are checked as on a direct connection.
package netdial

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// EnvProxy names the proxy, as http://[user:password@]host:port.
const EnvProxy = "OPENVIX_PROXY"

// lookupEnv is os.Getenv; tests replace it.
var lookupEnv = os.Getenv

// ErrProxy reports a proxy that is not usable or refused the connection.
var ErrProxy = errors.New("proxy")

// Dial connects to address (host:port) with d, whose Timeout covers the
// proxy's answer too.
func Dial(ctx context.Context, d net.Dialer, address string) (net.Conn, error) {
	value := lookupEnv(EnvProxy)
	if value == "" {
		return d.DialContext(ctx, "tcp", address)
	}
	proxy, err := parse(value)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(d.Timeout)
	if by, ok := ctx.Deadline(); ok && by.Before(deadline) {
		deadline = by
	}
	c, err := d.DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrProxy, proxy.Host, err)
	}
	// The proxy answers once the address does: the wait ends with ctx too.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	_ = c.SetDeadline(deadline)
	r, err := connect(c, proxy, address)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w %s: %w", ErrProxy, proxy.Host, err)
	}
	_ = c.SetDeadline(time.Time{})
	if r.Buffered() == 0 {
		return c, nil
	}
	// The other end spoke first and its words came along with the answer, as
	// an ESXi host's greeting on port 902 can.
	early, _ := r.Peek(r.Buffered())
	return &begun{Conn: c, early: append([]byte(nil), early...)}, nil
}

func parse(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.Hostname() == "" {
		// Not the value itself: it may hold a password.
		return nil, fmt.Errorf("%w: %s must be http://host:port", ErrProxy, EnvProxy)
	}
	return u, nil
}

func connect(c net.Conn, proxy *url.URL, address string) (*bufio.Reader, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
	if u := proxy.User; u != nil {
		password, _ := u.Password()
		req.Header.Set("Proxy-Authorization",
			"Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+password)))
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		reason, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s %s", address, resp.Status, reason)
	}
	return r, nil
}

// begun is a connection whose first bytes have been read already.
type begun struct {
	net.Conn
	early []byte
}

func (b *begun) Read(p []byte) (int, error) {
	if len(b.early) > 0 {
		n := copy(p, b.early)
		b.early = b.early[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}
