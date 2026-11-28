package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

type alertSender interface {
	send(context.Context, string, string, string) error
}

type monitor struct {
	ctx                     context.Context
	cfg                     config
	tracker                 *tracker
	sender                  alertSender
	location                *time.Location
	clock                   func() time.Time
	lines, events, excluded int
	nextReport              time.Time
}

func newMonitor(ctx context.Context, c config, sender alertSender, location *time.Location, clock func() time.Time) *monitor {
	return &monitor{ctx: ctx, cfg: c, tracker: newTracker(c), sender: sender, location: location, clock: clock, nextReport: clock().Add(15 * time.Second)}
}

func (m *monitor) processLine(line string) {
	m.lines++
	e, ok := parseEvent(line, m.location)
	if ok {
		m.events++
		if m.cfg.excludedIPs[e.ip] {
			m.excluded++
		}
	}
	now := m.clock()
	if !now.Before(m.nextReport) {
		log.Printf("Stream activity: lines=%d access_events=%d excluded_relay=%d", m.lines, m.events, m.excluded)
		m.lines, m.events, m.excluded = 0, 0, 0
		m.nextReport = now.Add(15 * time.Second)
	}
	if !ok {
		return
	}
	user, ips, alert := m.tracker.observe(e, now)
	if !alert {
		return
	}
	message := fmt.Sprintf("VPN: обнаружено несколько IP\nПользователь: %s\nIP за последние %d сек.: %d\nАдреса: %s", user, int(m.cfg.window.Seconds()), len(ips), strings.Join(ips, ", "))
	if m.cfg.dryRun {
		log.Printf("DRY RUN: %s", strings.ReplaceAll(message, "\n", " | "))
	} else if err := m.sender.send(m.ctx, m.cfg.botToken, m.cfg.chatID, message); err != nil {
		log.Print("Could not send Telegram alert; will retry on a later event")
		m.tracker.mark(user, now.Add(30*time.Second))
		return
	} else {
		log.Printf("Alert sent for user %s", user)
	}
	m.tracker.mark(user, now.Add(m.cfg.cooldown))
}
