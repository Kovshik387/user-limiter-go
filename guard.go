package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The guard forwards the bytes from a trusted relay without interpreting them.
// Xray must listen only on 127.0.0.1 before any guarded public port is enabled.
type guardConfig struct {
	bind, relay netip.Addr
	ports       []int
	maxConns    int
}

func loadGuardConfig() (guardConfig, error) {
	var c guardConfig
	var err error
	if c.bind, err = netip.ParseAddr(os.Getenv("GUARD_BIND_ADDRESS")); err != nil || !c.bind.Is4() || c.bind.IsUnspecified() || c.bind.IsLoopback() || c.bind.IsMulticast() {
		return c, errors.New("GUARD_BIND_ADDRESS must be a specific non-loopback IPv4 address")
	}
	if c.relay, err = netip.ParseAddr(os.Getenv("GUARD_RELAY_ADDRESS")); err != nil || !c.relay.Is4() || c.relay.IsUnspecified() || c.relay.IsLoopback() || c.relay.IsMulticast() || c.relay == c.bind {
		return c, errors.New("GUARD_RELAY_ADDRESS must be a distinct non-loopback IPv4 address")
	}
	seen := make(map[int]bool)
	for _, part := range strings.Split(os.Getenv("GUARD_PORTS"), ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1024 || port > 65535 || seen[port] {
			return c, errors.New("GUARD_PORTS must list unique unprivileged TCP ports")
		}
		seen[port] = true
		c.ports = append(c.ports, port)
	}
	if c.maxConns, err = positiveInt("GUARD_MAX_CONNECTIONS", "4096"); err != nil {
		return c, err
	}
	if c.maxConns > 65535 {
		return c, errors.New("GUARD_MAX_CONNECTIONS must not exceed 65535")
	}
	return c, nil
}

func trustedPeer(conn net.Conn, expected netip.Addr) bool {
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(peer.IP)
	return ok && ip.Unmap() == expected.Unmap()
}

func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

func guardConnection(ctx context.Context, inbound net.Conn, expected netip.Addr, backend string) {
	defer inbound.Close()
	if !trustedPeer(inbound, expected) {
		return
	}
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	outbound, err := dialer.DialContext(ctx, "tcp4", backend)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("Guard could not connect to the loopback backend")
		}
		return
	}
	defer outbound.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = inbound.Close()
			_ = outbound.Close()
		case <-done:
		}
	}()
	var both sync.WaitGroup
	both.Add(2)
	go func() { defer both.Done(); _, _ = io.Copy(outbound, inbound); closeWrite(outbound) }()
	go func() { defer both.Done(); _, _ = io.Copy(inbound, outbound); closeWrite(inbound) }()
	both.Wait()
	close(done)
}

func serveGuardListener(ctx context.Context, listener net.Listener, expected netip.Addr, backend string, semaphore chan struct{}, group *sync.WaitGroup) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		// Reject untrusted peers before reserving a slot or opening a backend.
		if !trustedPeer(conn, expected) {
			_ = conn.Close()
			continue
		}
		select {
		case semaphore <- struct{}{}:
			group.Add(1)
			go func() {
				defer group.Done()
				defer func() { <-semaphore }()
				guardConnection(ctx, conn, expected, backend)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func runGuard(ctx context.Context, c guardConfig) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	listeners := make([]net.Listener, 0, len(c.ports))
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	for _, port := range c.ports {
		lc := net.ListenConfig{KeepAlive: 30 * time.Second}
		listener, err := lc.Listen(ctx, "tcp4", net.JoinHostPort(c.bind.String(), strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("cannot listen on %s:%d: %w", c.bind, port, err)
		}
		listeners = append(listeners, listener)
	}
	semaphore := make(chan struct{}, c.maxConns)
	var handlers, acceptors sync.WaitGroup
	errorsCh := make(chan error, len(listeners))
	for index, listener := range listeners {
		port := c.ports[index]
		log.Printf("Guard listening on %s:%d for the trusted relay", c.bind, port)
		acceptors.Add(1)
		go func(l net.Listener, backend string) {
			defer acceptors.Done()
			errorsCh <- serveGuardListener(ctx, l, c.relay, backend, semaphore, &handlers)
		}(listener, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
	var result error
	select {
	case <-ctx.Done():
	case result = <-errorsCh:
	}
	cancel()
	for _, listener := range listeners {
		_ = listener.Close()
	}
	acceptors.Wait()
	handlers.Wait()
	return result
}

func guardMain() int {
	c, err := loadGuardConfig()
	if err != nil {
		log.Printf("Cannot start relay guard: %v", err)
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runGuard(ctx, c); err != nil {
		log.Printf("Relay guard stopped: %v", err)
		return 1
	}
	return 0
}
