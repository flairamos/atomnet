// Command relayd runs an atomnet relay.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"atomnet/internal/version"
	"atomnet/relayd/internal/config"
	"atomnet/relayd/internal/server"
)

func main() {
	configPath := flag.String("config", "relayd.json", "path to JSON configuration file")
	listen := flag.String("listen", "", "override the configured listen address")
	debug := flag.Bool("debug", false, "enable debug logging")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("relayd", version.Version)
		return
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := config.Load(*configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		logger.Error("load config", "err", err)
		os.Exit(1)
	}
	if cfg == nil {
		cfg = config.Default()
	}
	if *listen != "" {
		cfg.Listen = *listen
	}

	srv, err := server.New(cfg, logger)
	if err != nil {
		logger.Error("create server", "err", err)
		os.Exit(1)
	}
	if err := srv.Listen(); err != nil {
		logger.Error("listen", "err", err)
		os.Exit(1)
	}

	logger.Info("relay listening",
		"addr", srv.Addr().String(),
		"fingerprint", srv.Fingerprint(),
		"pid", os.Getpid(),
	)

	go func() {
		if err := srv.Serve(); err != nil {
			logger.Error("serve", "err", err)
			os.Exit(1)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	logger.Info("shutting down")
	if err := srv.Close(); err != nil {
		logger.Warn("close", "err", err)
	}
}
