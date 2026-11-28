package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestGuardConfigurationRequiresSpecificIPsAndPorts(t *testing.T) {
	t.Setenv("GUARD_BIND_ADDRESS", "193.233.136.58")
	t.Setenv("GUARD_RELAY_ADDRESS", "177.1.183.47")
	t.Setenv("GUARD_PORTS", "3443")
	c, err := loadGuardConfig()
	if err != nil || len(c.ports) != 1 || c.ports[0] != 3443 {
		t.Fatalf("unexpected valid configuration: %+v, %v", c, err)
	}
	for _, tc := range []struct{ key, value string }{
		{"GUARD_BIND_ADDRESS", "0.0.0.0"}, {"GUARD_RELAY_ADDRESS", "127.0.0.1"},
		{"GUARD_RELAY_ADDRESS", "193.233.136.58"}, {"GUARD_PORTS", "22"}, {"GUARD_PORTS", "3443,3443"},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := loadGuardConfig(); err == nil {
				t.Fatal("unsafe configuration must fail")
			}
		})
	}
}

func startGuardTest(t *testing.T, trusted string) (net.Listener, net.Listener) {
	t.Helper()
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gate, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = backend.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var handlers sync.WaitGroup
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_ = serveGuardListener(ctx, gate, netip.MustParseAddr(trusted), backend.Addr().String(), make(chan struct{}, 8), &handlers)
		handlers.Wait()
	}()
	t.Cleanup(func() {
		cancel()
		_ = gate.Close()
		_ = backend.Close()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("guard failed to stop")
		}
	})
	return gate, backend
}

func TestGuardRejectsUntrustedSourceBeforeConnectingBackend(t *testing.T) {
	gate, backend := startGuardTest(t, "192.0.2.1")
	client, err := net.DialTimeout("tcp4", gate.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = client.Write([]byte("fake-proxy-header"))
	var b [1]byte
	if n, _ := client.Read(b[:]); n != 0 {
		t.Fatal("untrusted connection returned data")
	}
	_ = backend.(*net.TCPListener).SetDeadline(time.Now().Add(250 * time.Millisecond))
	if conn, err := backend.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("untrusted peer reached backend")
	}
}

func TestGuardForwardsProxyV2BytesUnchanged(t *testing.T) {
	gate, backend := startGuardTest(t, "127.0.0.1")
	payload := append([]byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c0123456789ab"), []byte("VPN_TEST")...)
	received := make(chan []byte, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		received <- buf
		_, _ = conn.Write([]byte("OK"))
	}()
	client, err := net.DialTimeout("tcp4", gate.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "OK" {
		t.Fatalf("unexpected response %q", reply)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, payload) {
			t.Fatal("PROXY or payload bytes changed")
		}
	case <-time.After(time.Second):
		t.Fatal("no backend data")
	}
}

func TestGuardCancellationClosesIdleConnections(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	gate, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handlers sync.WaitGroup
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_ = serveGuardListener(ctx, gate, netip.MustParseAddr("127.0.0.1"), backend.Addr().String(), make(chan struct{}, 2), &handlers)
		handlers.Wait()
	}()
	client, err := net.DialTimeout("tcp4", gate.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = backend.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	server, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cancel()
	_ = gate.Close()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if n, err := client.Read(b[:]); n != 0 || err == nil {
		t.Fatalf("idle connection remained open: n=%d, err=%v", n, err)
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("idle connection was not closed")
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("guard failed to stop idle connections")
	}
}
