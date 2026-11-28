package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"atomnet/core/client"
	"atomnet/core/identity"
	"atomnet/internal/certs"
	"atomnet/internal/id"
)

// Check is one diagnostic result, shared by the CLI and the web UI.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func runDoctor(ident *identity.Identity, cfg *config) []Check {
	checks := make([]Check, 0, 8)
	add := func(name string, ok bool, detail string) {
		checks = append(checks, Check{Name: name, OK: ok, Detail: detail})
	}

	if ident == nil {
		add("identity", false, "no identity loaded")
	} else {
		add("identity", true, id.Group(ident.DeviceIDString()))
	}

	relayReady := cfg != nil && cfg.Relay != "" && cfg.RelayFingerprint != ""
	if cfg == nil {
		add("relay config", false, "no configuration")
	} else if !relayReady {
		add("relay config", false, "run: atomnet-cli relay <host:port> <fingerprint>")
	} else {
		add("relay config", true, cfg.Relay)
	}

	if cfg != nil && cfg.RelayFingerprint != "" {
		if _, err := certs.ParseFingerprint(cfg.RelayFingerprint); err != nil {
			add("relay fingerprint", false, err.Error())
		} else {
			add("relay fingerprint", true, "well formed SHA-256")
		}
	} else {
		add("relay fingerprint", false, "missing")
	}

	if err := os.MkdirAll(downloadsDir(), 0o700); err != nil {
		add("data directory", false, err.Error())
	} else {
		f, err := os.CreateTemp(downloadsDir(), ".doctor-*")
		if err != nil {
			add("data directory", false, err.Error())
		} else {
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
			add("data directory", true, filepath.Dir(downloadsDir()))
		}
	}

	if ident != nil && relayReady {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		c, err := client.Dial(ctx, cfg.Relay, cfg.RelayFingerprint, ident, logger)
		cancel()
		if err != nil {
			add("relay handshake", false, err.Error())
		} else {
			_ = c.Close()
			add("relay handshake", true, "DTLS + registration succeeded")
		}
	} else {
		add("relay handshake", false, "skipped: relay or identity missing")
	}

	if cfg != nil {
		names := make([]string, 0, len(cfg.Contacts))
		for _, c := range cfg.Contacts {
			if c.Name != "" {
				names = append(names, c.Name)
			}
		}
		detail := fmt.Sprintf("%d saved", len(cfg.Contacts))
		if len(names) > 0 {
			detail += ": " + strings.Join(names, ", ")
		}
		add("contacts", true, detail)
	}

	return checks
}

func cmdDoctor() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	checks := runDoctor(ident, cfg)
	failures := 0
	for _, c := range checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
			failures++
		}
		fmt.Printf("%s %-18s %s\n", mark, c.Name, c.Detail)
	}
	if failures > 0 {
		return fmt.Errorf("%d check(s) failed", failures)
	}
	fmt.Println("\nall checks passed")
	return nil
}
