package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata"
)

func run(args []string) int {
	if len(args) == 1 && args[0] == "--relay-guard" {
		return guardMain()
	}
	if len(args) > 1 || (len(args) == 1 && args[0] != "--test-telegram") {
		log.Print("Usage: user-limiter [--test-telegram|--relay-guard]")
		return 2
	}
	testTelegram := len(args) == 1
	c, err := loadConfig(testTelegram)
	if err != nil {
		log.Printf("Cannot start limiter: %v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sender := telegramSender{baseURL: "https://api.telegram.org", client: apiClient(10 * time.Second)}
	if testTelegram {
		if err := sender.send(ctx, c.botToken, c.chatID, "VPN: проверка уведомлений прошла успешно."); err != nil {
			log.Print("Telegram test message could not be sent")
			return 1
		}
		log.Print("Telegram test message sent")
		return 0
	}
	location, err := time.LoadLocation(envOr("TZ", "UTC"))
	if err != nil {
		log.Print("TZ is not a valid time zone")
		return 1
	}
	log.Printf("Watching Marzban logs; dry_run=%t", c.dryRun)
	m := newMonitor(ctx, c, sender, location, time.Now)
	runStream(ctx, c, apiClient(10*time.Second), m.processLine)
	return 0
}

func main() { os.Exit(run(os.Args[1:])) }
