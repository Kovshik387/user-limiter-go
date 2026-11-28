package main

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var eventPattern = regexp.MustCompile(`\bfrom\s+(?:tcp:)?(\[[0-9a-fA-F:.]+\]|[0-9.]+):(\d+)\s+accepted\s+\S+\s+\[([^\]]+)\].*?\bemail:\s*(\S+)`)
var timestampPattern = regexp.MustCompile(`\b\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\b`)
var userPrefixPattern = regexp.MustCompile(`^\d+\.`)

type event struct {
	ip                netip.Addr
	inbound, username string
	seen              time.Time
}

func parseEvent(line string, location *time.Location) (event, bool) {
	var e event
	m := eventPattern.FindStringSubmatch(line)
	if m == nil {
		return e, false
	}
	ip, err := netip.ParseAddr(strings.Trim(m[1], "[]"))
	if err != nil {
		return e, false
	}
	port, err := strconv.Atoi(m[2])
	if err != nil || port < 1 || port > 65535 {
		return e, false
	}
	stamp := timestampPattern.FindString(line)
	if stamp == "" {
		return e, false
	}
	seen, err := time.ParseInLocation("2006/01/02 15:04:05", stamp, location)
	if err != nil {
		return e, false
	}
	inbound := m[3]
	for _, sep := range []string{" -> ", " >> "} {
		if index := strings.Index(inbound, sep); index >= 0 {
			inbound = inbound[:index]
			break
		}
	}
	e = event{ip: ip.Unmap(), inbound: strings.TrimSpace(inbound), username: userPrefixPattern.ReplaceAllString(m[4], ""), seen: seen}
	return e, e.username != "" && e.inbound != ""
}

type tracker struct {
	cfg         config
	users       map[string]map[netip.Addr]time.Time
	nextAlert   map[string]time.Time
	lastCleanup time.Time
}

func newTracker(c config) *tracker {
	return &tracker{cfg: c, users: make(map[string]map[netip.Addr]time.Time), nextAlert: make(map[string]time.Time)}
}

func (t *tracker) observe(e event, now time.Time) (string, []string, bool) {
	if t.cfg.excludedIPs[e.ip] || (len(t.cfg.inbounds) > 0 && !t.cfg.inbounds[e.inbound]) || t.cfg.exemptUsers[e.username] {
		return "", nil, false
	}
	if e.seen.After(now.Add(2*time.Second)) || now.Sub(e.seen) > t.cfg.window {
		return "", nil, false
	}
	if e.seen.After(now) {
		e.seen = now
	}
	if t.lastCleanup.IsZero() || now.Sub(t.lastCleanup) >= time.Minute {
		t.cleanup(now)
	}
	addresses := t.users[e.username]
	if addresses == nil {
		addresses = make(map[netip.Addr]time.Time)
		t.users[e.username] = addresses
	}
	if previous := addresses[e.ip]; previous.IsZero() || e.seen.After(previous) {
		addresses[e.ip] = e.seen
	}
	for ip, seen := range addresses {
		if now.Sub(seen) > t.cfg.window {
			delete(addresses, ip)
		}
	}
	limit := t.cfg.maxIPs
	if special, ok := t.cfg.userLimits[e.username]; ok {
		limit = special
	}
	if len(addresses) <= limit || now.Before(t.nextAlert[e.username]) {
		return "", nil, false
	}
	ips := make([]string, 0, len(addresses))
	for ip := range addresses {
		ips = append(ips, ip.String())
	}
	sort.Strings(ips)
	return e.username, ips, true
}

func (t *tracker) mark(user string, next time.Time) { t.nextAlert[user] = next }

func (t *tracker) cleanup(now time.Time) {
	for user, addresses := range t.users {
		for ip, seen := range addresses {
			if now.Sub(seen) > t.cfg.window {
				delete(addresses, ip)
			}
		}
		if len(addresses) == 0 {
			delete(t.users, user)
		}
	}
	for user, next := range t.nextAlert {
		if !now.Before(next) {
			delete(t.nextAlert, user)
		}
	}
	t.lastCleanup = now
}
