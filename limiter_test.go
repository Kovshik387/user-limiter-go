package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type recordingSender struct {
	messages []string
	failures int
}

func (s *recordingSender) send(_ context.Context, _, _, text string) error {
	if s.failures > 0 {
		s.failures--
		return errors.New("offline")
	}
	s.messages = append(s.messages, text)
	return nil
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseEvent(t *testing.T) {
	cases := []struct {
		line, address, user, inbound string
		valid                        bool
	}{
		{"2026/11/23 20:12:22 from 8.8.8.8:39716 accepted udp:1.1.1.1:53 [GITHUB -> dns-out] email: 75.user", "8.8.8.8", "user", "GITHUB", true},
		{"2026/11/23 20:12:22 from tcp:[2001:4860:4860::8888]:4321 accepted tcp:x:443 [XHTTP -> DIRECT] email: 7.user", "2001:4860:4860::8888", "user", "XHTTP", true},
		{"2026/11/23 20:12:22 from 203.0.113.10:12345 accepted tcp:x:443 [LIMITER-TEST >> DIRECT] email: limiter-test", "203.0.113.10", "limiter-test", "LIMITER-TEST", true},
		{"2026/11/23 20:12:22 from 8.8.8.8:99999 accepted tcp:x:443 [GITHUB -> DIRECT] email: user", "", "", "", false},
		{"from 8.8.8.8:42 accepted tcp:x:443 [GITHUB -> DIRECT] email: user", "", "", "", false},
	}
	for _, tc := range cases {
		e, ok := parseEvent(tc.line, time.UTC)
		if ok != tc.valid {
			t.Errorf("parse %q: valid=%v", tc.line, ok)
			continue
		}
		if ok && (e.ip.String() != tc.address || e.username != tc.user || e.inbound != tc.inbound) {
			t.Errorf("unexpected event: %+v", e)
		}
	}
}

func TestTrackerWindowLimitsAndReplay(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	c := config{maxIPs: 1, window: 10 * time.Minute, cooldown: 30 * time.Minute,
		excludedIPs: map[netip.Addr]bool{ip("177.1.183.47"): true}, inbounds: map[string]bool{"GITHUB": true},
		userLimits: map[string]int{"family": 2}, exemptUsers: map[string]bool{"service": true}}
	tr := newTracker(c)
	makeEvent := func(addr, user, inbound string, seen time.Time) event {
		return event{ip: ip(addr), username: user, inbound: inbound, seen: seen}
	}
	if _, _, ok := tr.observe(makeEvent("177.1.183.47", "family", "GITHUB", now), now); ok {
		t.Fatal("relay must be ignored")
	}
	if _, _, ok := tr.observe(makeEvent("1.1.1.1", "service", "GITHUB", now), now); ok {
		t.Fatal("exempt user must be ignored")
	}
	if _, _, ok := tr.observe(makeEvent("1.1.1.1", "family", "OTHER", now), now); ok {
		t.Fatal("other inbound must be ignored")
	}
	if _, _, ok := tr.observe(makeEvent("1.1.1.1", "family", "GITHUB", now.Add(-11*time.Minute)), now); ok {
		t.Fatal("stale event must be ignored")
	}
	for _, addr := range []string{"1.1.1.1", "8.8.8.8"} {
		if _, _, ok := tr.observe(makeEvent(addr, "family", "GITHUB", now.Add(-time.Minute)), now); ok {
			t.Fatal("special limit should allow 2 IPs")
		}
	}
	user, ips, ok := tr.observe(makeEvent("9.9.9.9", "family", "GITHUB", now), now)
	if !ok || user != "family" || len(ips) != 3 {
		t.Fatalf("expected 3 IP alert, got %s %v %v", user, ips, ok)
	}
	tr.mark(user, now.Add(c.cooldown))
	if _, _, ok := tr.observe(makeEvent("9.9.9.9", "family", "GITHUB", now.Add(time.Second)), now.Add(time.Second)); ok {
		t.Fatal("cooldown must suppress duplicates")
	}
	replay := now.Add(-time.Minute)
	tr.observe(makeEvent("1.1.1.1", "family", "GITHUB", replay), now.Add(2*time.Second))
	if !tr.users["family"][ip("1.1.1.1")].Equal(replay) {
		t.Fatal("replayed event must not gain a fresh timestamp")
	}
	tr.cleanup(now.Add(11 * time.Minute))
	if len(tr.users) != 0 {
		t.Fatalf("expired users must be removed: %v", tr.users)
	}
}

func TestConfigSecurity(t *testing.T) {
	for _, raw := range []string{"http://example.com:8000", "https://user:password@example.com", "http://127.0.0.1:8000/?token=x"} {
		if _, err := validPanelURL(raw); err == nil {
			t.Errorf("unsafe URL accepted: %s", raw)
		}
	}
	if _, err := validPanelURL("http://127.0.0.1:8000/"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DRY_RUN", "false")
	if _, err := loadConfig(false); err == nil {
		t.Fatal("invalid DRY_RUN must fail closed")
	}
	t.Setenv("DRY_RUN", "1")
	t.Setenv("TELEGRAM_BOT_TOKEN", "fake")
	t.Setenv("TELEGRAM_CHAT_ID", "-10042")
	if _, err := loadConfig(true); err == nil {
		t.Fatal("test Telegram must not send in dry-run mode")
	}
}

func TestLoadConfigIndividualLimitsAndExclusions(t *testing.T) {
	t.Setenv("LOG_SOURCE", "marzban")
	t.Setenv("MARZBAN_URL", "http://127.0.0.1:8000")
	t.Setenv("MARZBAN_USERNAME", "admin")
	t.Setenv("MARZBAN_PASSWORD", "test")
	t.Setenv("DRY_RUN", "1")
	t.Setenv("EXCLUDED_IPS", "177.1.183.47,2001:db8::1")
	t.Setenv("INBOUNDS", "GITHUB,GITHUB-DIRECT")
	t.Setenv("USER_LIMITS", `{"family":2}`)
	t.Setenv("EXEMPT_USERS", "service")
	c, err := loadConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	if c.userLimits["family"] != 2 || !c.exemptUsers["service"] || !c.excludedIPs[ip("177.1.183.47")] || !c.inbounds["GITHUB"] {
		t.Fatalf("configuration not applied: %+v", c)
	}
	t.Setenv("USER_LIMITS", `{"family":true}`)
	if _, err := loadConfig(false); err == nil {
		t.Fatal("invalid per-user limit must fail")
	}
}

func TestMarzbanAndTelegramHTTP(t *testing.T) {
	var mu sync.Mutex
	var received []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/token":
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("username") != "admin" || r.Form.Get("password") != "password" {
				http.Error(w, "unauthorized", 401)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"test-token"}`)
		case "/api/core/logs":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				http.Error(w, "unauthorized", 403)
				return
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.CloseNow()
			_ = conn.Write(r.Context(), websocket.MessageText, []byte("2026/11/26 12:00:00 from 8.8.8.8:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample"))
		case "/botfake/sendMessage":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			received = append(received, body["chat_id"], body["text"])
			mu.Unlock()
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var lines []string
	_ = streamOnce(ctx, config{panelURL: server.URL, username: "admin", password: "password"}, apiClient(5*time.Second), func(line string) { lines = append(lines, line) })
	if len(lines) != 1 || !strings.Contains(lines[0], "email: 75.sample") {
		t.Fatalf("unexpected log stream: %v", lines)
	}
	sender := telegramSender{baseURL: server.URL, client: apiClient(5 * time.Second)}
	if err := sender.send(ctx, "fake", "-10042", "test"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || received[0] != "-10042" || received[1] != "test" {
		t.Fatalf("unexpected Telegram payload: %v", received)
	}
}

func TestAuthenticationErrorDoesNotExposePassword(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "secret-password", http.StatusUnauthorized)
	}))
	defer server.Close()
	_, err := login(context.Background(), config{panelURL: server.URL, username: "admin", password: "secret-password"}, apiClient(time.Second))
	if err == nil || strings.Contains(err.Error(), "secret-password") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMonitorAlertsAndDryRun(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	c := config{maxIPs: 1, window: 10 * time.Minute, cooldown: 30 * time.Minute,
		excludedIPs: map[netip.Addr]bool{ip("177.1.183.47"): true}, inbounds: map[string]bool{"GITHUB": true}}
	lines := []string{
		"2026/11/26 12:00:00 from 177.1.183.47:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample",
		"2026/11/26 12:00:00 from 1.1.1.1:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample",
		"2026/11/26 12:00:00 from 8.8.8.8:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample",
	}
	sender := &recordingSender{}
	m := newMonitor(context.Background(), c, sender, time.UTC, func() time.Time { return now })
	for _, line := range lines {
		m.processLine(line)
	}
	m.processLine(lines[2])
	if len(sender.messages) != 1 || !strings.Contains(sender.messages[0], "sample") || !strings.Contains(sender.messages[0], "8.8.8.8") {
		t.Fatalf("expected one useful notification, got %v", sender.messages)
	}
	if strings.Contains(sender.messages[0], "177.1.183.47") {
		t.Fatal("relay IP must not be sent")
	}
	c.dryRun = true
	drySender := &recordingSender{}
	dryMonitor := newMonitor(context.Background(), c, drySender, time.UTC, func() time.Time { return now })
	for _, line := range lines {
		dryMonitor.processLine(line)
	}
	if len(drySender.messages) != 0 {
		t.Fatal("dry run must not send notifications")
	}
}

func TestMonitorRetriesTelegramOnlyAfterBackoff(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	c := config{maxIPs: 1, window: 10 * time.Minute, cooldown: 30 * time.Minute}
	sender := &recordingSender{failures: 1}
	m := newMonitor(context.Background(), c, sender, time.UTC, func() time.Time { return now })
	line1 := "2026/11/26 12:00:00 from 1.1.1.1:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample"
	line2 := "2026/11/26 12:00:00 from 8.8.8.8:1234 accepted tcp:x:443 [GITHUB -> DIRECT] email: 75.sample"
	m.processLine(line1)
	m.processLine(line2)
	now = now.Add(20 * time.Second)
	m.processLine(line2)
	if len(sender.messages) != 0 {
		t.Fatal("retry must wait for backoff")
	}
	now = now.Add(11 * time.Second)
	m.processLine(line2)
	if len(sender.messages) != 1 {
		t.Fatal("expected retry on later event")
	}
}
