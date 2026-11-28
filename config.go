package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type config struct {
	panelURL, username, password string
	botToken, chatID             string
	window, cooldown             time.Duration
	maxIPs                       int
	userLimits                   map[string]int
	exemptUsers, inbounds        map[string]bool
	excludedIPs                  map[netip.Addr]bool
	dryRun                       bool
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func positiveInt(key, fallback string) (int, error) {
	n, err := strconv.Atoi(envOr(key, fallback))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

func csvSet(value string) map[string]bool {
	result := make(map[string]bool)
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			result[part] = true
		}
	}
	return result
}

func validPanelURL(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("MARZBAN_URL must be an HTTP(S) base URL without credentials or query")
	}
	if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost" {
		return "", fmt.Errorf("unencrypted Marzban access is allowed only over loopback")
	}
	return strings.TrimRight(value, "/"), nil
}

func loadConfig(testTelegram bool) (config, error) {
	var c config
	dry := envOr("DRY_RUN", "1")
	if dry != "0" && dry != "1" {
		return c, fmt.Errorf("DRY_RUN must be 1 (test) or 0 (send alerts)")
	}
	c.dryRun = dry == "1"
	c.botToken, c.chatID = os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID")
	if (testTelegram || !c.dryRun) && (c.botToken == "" || c.chatID == "") {
		return c, fmt.Errorf("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required")
	}
	if testTelegram {
		if c.dryRun {
			return c, fmt.Errorf("set DRY_RUN=0 to send a Telegram test message")
		}
		return c, nil
	}
	if envOr("LOG_SOURCE", "marzban") != "marzban" {
		return c, fmt.Errorf("LOG_SOURCE must be marzban")
	}
	var err error
	if c.panelURL, err = validPanelURL(envOr("MARZBAN_URL", "http://127.0.0.1:8000")); err != nil {
		return c, err
	}
	c.username, c.password = os.Getenv("MARZBAN_USERNAME"), os.Getenv("MARZBAN_PASSWORD")
	if c.username == "" || c.password == "" {
		return c, fmt.Errorf("MARZBAN_USERNAME and MARZBAN_PASSWORD are required")
	}
	var windowSeconds, cooldownSeconds int
	if c.maxIPs, err = positiveInt("MAX_IPS", "1"); err != nil {
		return c, err
	}
	if windowSeconds, err = positiveInt("WINDOW_SECONDS", "600"); err != nil {
		return c, err
	}
	if cooldownSeconds, err = positiveInt("COOLDOWN_SECONDS", "1800"); err != nil {
		return c, err
	}
	if int64(windowSeconds) > int64((1<<63-1)/int64(time.Second)) || int64(cooldownSeconds) > int64((1<<63-1)/int64(time.Second)) {
		return c, fmt.Errorf("time window or cooldown is too large")
	}
	c.window, c.cooldown = time.Duration(windowSeconds)*time.Second, time.Duration(cooldownSeconds)*time.Second
	c.userLimits = make(map[string]int)
	if err := json.Unmarshal([]byte(envOr("USER_LIMITS", "{}")), &c.userLimits); err != nil || c.userLimits == nil {
		return c, fmt.Errorf("USER_LIMITS must be a JSON object")
	}
	for user, limit := range c.userLimits {
		if user == "" || limit < 1 {
			return c, fmt.Errorf("USER_LIMITS must map non-empty usernames to positive integers")
		}
	}
	c.exemptUsers, c.inbounds = csvSet(os.Getenv("EXEMPT_USERS")), csvSet(os.Getenv("INBOUNDS"))
	c.excludedIPs = make(map[netip.Addr]bool)
	for ip := range csvSet(os.Getenv("EXCLUDED_IPS")) {
		address, err := netip.ParseAddr(ip)
		if err != nil {
			return c, fmt.Errorf("EXCLUDED_IPS contains an invalid IP address")
		}
		c.excludedIPs[address.Unmap()] = true
	}
	if len(c.excludedIPs) == 0 {
		return c, fmt.Errorf("EXCLUDED_IPS must include the relay IP")
	}
	return c, nil
}
