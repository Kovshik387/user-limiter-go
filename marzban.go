package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

type streamError struct {
	stage  string
	status int
}

func (e *streamError) Error() string {
	if e.status > 0 {
		return fmt.Sprintf("%s failed (HTTP %d)", e.stage, e.status)
	}
	return e.stage + " failed"
}

func apiClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func login(ctx context.Context, c config, client *http.Client) (string, error) {
	form := url.Values{"username": {c.username}, "password": {c.password}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.panelURL+"/api/admin/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", &streamError{stage: "Marzban authentication"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", &streamError{stage: "Marzban authentication"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", &streamError{stage: "Marzban authentication", status: resp.StatusCode}
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil || result.AccessToken == "" {
		return "", &streamError{stage: "Marzban token response"}
	}
	return result.AccessToken, nil
}

func websocketURL(base string) string {
	u, _ := url.Parse(base)
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/core/logs"
	return u.String()
}

func streamOnce(ctx context.Context, c config, client *http.Client, onLine func(string)) error {
	token, err := login(ctx, c, client)
	if err != nil {
		return err
	}
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+token)
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	wsClient := apiClient(0)
	conn, resp, err := websocket.Dial(dialCtx, websocketURL(c.panelURL), &websocket.DialOptions{HTTPClient: wsClient, HTTPHeader: header})
	cancel()
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return &streamError{stage: "Marzban WebSocket", status: status}
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	log.Print("Connected to Marzban core log stream")

	pingCtx, stopPing := context.WithCancel(ctx)
	defer stopPing()
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-ticker.C:
				ping, cancel := context.WithTimeout(pingCtx, 10*time.Second)
				err := conn.Ping(ping)
				cancel()
				if err != nil {
					_ = conn.CloseNow()
					return
				}
			}
		}
	}()
	for {
		_, message, err := conn.Read(ctx)
		if err != nil {
			return &streamError{stage: "Marzban WebSocket stream"}
		}
		for _, line := range strings.Split(string(message), "\n") {
			if line != "" {
				onLine(line)
			}
		}
	}
}

func runStream(ctx context.Context, c config, client *http.Client, onLine func(string)) {
	for ctx.Err() == nil {
		err := streamOnce(ctx, c, client, onLine)
		if ctx.Err() != nil {
			return
		}
		log.Printf("%v", err)
		delay := 10 * time.Second
		if e, ok := err.(*streamError); ok && (e.status == http.StatusUnauthorized || e.status == http.StatusForbidden) {
			delay = 5 * time.Minute
			log.Print("Check Marzban administrator credentials and sudo permissions; recreate the container after fixing .env")
		}
		log.Printf("Reconnecting to Marzban in %s", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
