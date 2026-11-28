// Command atomnet-cli is a minimal command line client used to exercise the
// protocol and to serve as executable documentation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"atomnet/core/client"
	"atomnet/core/identity"
	"atomnet/internal/id"
	"atomnet/internal/version"
)

const operationTimeout = 20 * time.Second

type config struct {
	Relay            string                      `json:"relay"`
	RelayFingerprint string                      `json:"relay_fingerprint"`
	Contacts         map[string]identity.Contact `json:"contacts"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit()
	case "whoami":
		err = cmdWhoami()
	case "relay":
		err = cmdRelay(os.Args[2:])
	case "add":
		err = cmdAdd(os.Args[2:])
	case "contacts":
		err = cmdContacts()
	case "lookup":
		err = cmdLookup(os.Args[2:])
	case "send":
		err = cmdSend(os.Args[2:])
	case "sendfile":
		err = cmdSendFile(os.Args[2:])
	case "rtp":
		err = cmdRTP(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
	case "doctor":
		err = cmdDoctor()
	case "version":
		fmt.Println("atomnet-cli", version.Version)
		return
	case "listen":
		err = cmdListen()
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `atomnet-cli - minimal atomnet client

  init                         generate a device identity and print its contact card
  whoami                       print this device's id and contact card
  relay <host:port> <fp>       configure the relay address and certificate fingerprint
  add <contact> [name]         save a contact card
  contacts                     list saved contacts
  lookup <peer>                ask the relay whether a peer is online
  send <peer> <text>           open a session and send one message
  sendfile <peer> <path>       send a file (receiver pulls chunks)
  rtp <peer> <local> <dest>    tunnel raw RTP/UDP packets to a peer
  ui [flags]                   serve a local web UI (default 127.0.0.1:8787)
  doctor                       check identity, relay config and handshake
  version                      print the version
  listen                       receive messages and save incoming files

Environment:
  ATOMNET_HOME                 data directory (default: <user config dir>/atomnet)

The first run needs a relay. The relay prints its certificate fingerprint on
startup; pin that value here.
`)
}

func dataDir() string {
	if d := os.Getenv("ATOMNET_HOME"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "atomnet")
}

func identityPath() string { return filepath.Join(dataDir(), "identity.json") }
func configPath() string   { return filepath.Join(dataDir(), "config.json") }

func downloadsDir() string { return filepath.Join(dataDir(), "downloads") }

func loadConfig() (*config, error) {
	cfg := &config{Contacts: make(map[string]identity.Contact)}
	data, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", configPath(), err)
	}
	if cfg.Contacts == nil {
		cfg.Contacts = make(map[string]identity.Contact)
	}
	return cfg, nil
}

func saveConfig(cfg *config) error {
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath(), data, 0o600)
}

func loadIdentity(create bool) (*identity.Identity, error) {
	ident, err := identity.Load(identityPath())
	if err == nil {
		return ident, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !create {
		return nil, errors.New("no identity yet; run 'atomnet-cli init'")
	}
	ident, err = identity.Generate()
	if err != nil {
		return nil, err
	}
	if err := ident.Save(identityPath()); err != nil {
		return nil, err
	}
	return ident, nil
}

func printIdentity(ident *identity.Identity) {
	fmt.Printf("device id : %s\n", id.Group(id.Encode(ident.DeviceID())))
	fmt.Printf("contact   : %s\n", ident.Contact("").String())
}

func cmdInit() error {
	if _, err := os.Stat(identityPath()); err == nil {
		ident, err := loadIdentity(true)
		if err != nil {
			return err
		}
		fmt.Println("identity already exists:")
		printIdentity(ident)
		return nil
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}
	fmt.Println("new identity created at", identityPath())
	printIdentity(ident)
	fmt.Println("\nshare the contact string above. Keeps a backup: reinstalling creates a new identity.")
	return nil
}

func cmdWhoami() error {
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}
	printIdentity(ident)
	return nil
}

func cmdRelay(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: atomnet-cli relay <host:port> <fingerprint>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.Relay = args[0]
	cfg.RelayFingerprint = args[1]
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("relay set to %s\nfingerprint %s\n", cfg.Relay, cfg.RelayFingerprint)
	return nil
}

func cmdAdd(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: atomnet-cli add <contact> [name]")
	}
	contact, err := identity.ParseContact(args[0])
	if err != nil {
		return err
	}
	if len(args) > 1 {
		contact.Name = strings.Join(args[1:], " ")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.Contacts[contact.ID()] = contact
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("saved %s (%s)\n", contact.Name, id.Group(contact.ID()))
	return nil
}

func cmdContacts() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if len(cfg.Contacts) == 0 {
		fmt.Println("no contacts")
		return nil
	}
	names := make([]string, 0, len(cfg.Contacts))
	for k := range cfg.Contacts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		c := cfg.Contacts[k]
		name := c.Name
		if name == "" {
			name = "(unnamed)"
		}
		fmt.Printf("%-20s %s\n", name, id.Group(c.ID()))
	}
	return nil
}

func resolvePeer(cfg *config, arg string) (identity.Contact, error) {
	if strings.HasPrefix(strings.ToLower(arg), "atomnet:") {
		return identity.ParseContact(arg)
	}
	if c, ok := cfg.Contacts[arg]; ok {
		return c, nil
	}
	for _, c := range cfg.Contacts {
		if strings.EqualFold(c.Name, arg) {
			return c, nil
		}
	}
	if dev, err := id.Decode(arg); err == nil {
		if c, ok := cfg.Contacts[id.Encode(dev)]; ok {
			return c, nil
		}
	}
	return identity.Contact{}, fmt.Errorf("unknown peer %q (add it with 'atomnet-cli add')", arg)
}

func label(cfg *config, peer identity.Contact) string {
	if c, ok := cfg.Contacts[peer.ID()]; ok && c.Name != "" {
		return c.Name
	}
	encoded := peer.ID()
	return id.Group(encoded)
}

func connect(ctx context.Context, cfg *config, ident *identity.Identity) (*client.Client, error) {
	if cfg.Relay == "" || cfg.RelayFingerprint == "" {
		return nil, errors.New("relay not configured; run 'atomnet-cli relay <host:port> <fingerprint>'")
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	return client.Dial(ctx, cfg.Relay, cfg.RelayFingerprint, ident, logger)
}

func cmdLookup(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: atomnet-cli lookup <peer>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	peer, err := resolvePeer(cfg, args[0])
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()

	c, err := connect(ctx, cfg, ident)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	online, err := c.Lookup(ctx, peer.DeviceID)
	if err != nil {
		return err
	}
	if online {
		fmt.Printf("%s is online\n", label(cfg, peer))
	} else {
		fmt.Printf("%s is offline\n", label(cfg, peer))
	}
	return nil
}

func cmdSend(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: atomnet-cli send <peer> <text>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	peer, err := resolvePeer(cfg, args[0])
	if err != nil {
		return err
	}
	text := strings.Join(args[1:], " ")

	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()

	c, err := connect(ctx, cfg, ident)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	online, err := c.Lookup(ctx, peer.DeviceID)
	if err != nil {
		return err
	}
	if !online {
		return fmt.Errorf("%s is offline; message dropped", label(cfg, peer))
	}

	sess, err := c.OpenSession(ctx, peer)
	if err != nil {
		if errors.Is(err, client.ErrOffline) {
			return fmt.Errorf("%s is offline; message dropped", label(cfg, peer))
		}
		return fmt.Errorf("open session: %w", err)
	}
	if err := c.SendText(sess, text); err != nil {
		return err
	}
	fmt.Printf("sent %d bytes to %s (no delivery confirmation by design)\n", len(text), label(cfg, peer))
	return nil
}

func cmdSendFile(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: atomnet-cli sendfile <peer> <path>")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	peer, err := resolvePeer(cfg, args[0])
	if err != nil {
		return err
	}

	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	c, err := connect(ctx, cfg, ident)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	sess, err := c.OpenSession(ctx, peer)
	if err != nil {
		if errors.Is(err, client.ErrOffline) {
			return fmt.Errorf("%s is offline", label(cfg, peer))
		}
		return fmt.Errorf("open session: %w", err)
	}

	offer, err := c.SendFile(ctx, sess, args[1])
	if err != nil {
		return err
	}
	fmt.Printf("sent %s (%d bytes, sha256 %x) to %s\n", offer.Name, offer.Size, offer.SHA256[:6], label(cfg, peer))
	return nil
}

// cmdRTP bridges a local UDP socket to an end-to-end session. Packets arriving
// on local-listen are sent to the peer; packets from the peer are written to
// deliver-to. Intended for feeding real media tools (ffmpeg, gstreamer, ...).
func cmdRTP(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: atomnet-cli rtp <peer> <local-listen> <deliver-to>")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	peer, err := resolvePeer(cfg, args[0])
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	localAddr, err := net.ResolveUDPAddr("udp", args[1])
	if err != nil {
		return err
	}
	in, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	deliverAddr, err := net.ResolveUDPAddr("udp", args[2])
	if err != nil {
		return err
	}
	out, err := net.DialUDP("udp", nil, deliverAddr)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c, err := connect(ctx, cfg, ident)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	var sent, received atomic.Uint64
	c.OnRTP(func(_ identity.Contact, packet []byte) {
		if _, err := out.Write(packet); err == nil {
			received.Add(1)
		}
	})

	sess, err := c.OpenSession(ctx, peer)
	if err != nil {
		if errors.Is(err, client.ErrOffline) {
			return fmt.Errorf("%s is offline", label(cfg, peer))
		}
		return fmt.Errorf("open session: %w", err)
	}

	go func() {
		buf := make([]byte, client.MaxRTPPacket+1)
		for {
			n, _, err := in.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n <= 0 || n > client.MaxRTPPacket {
				continue
			}
			if err := c.SendRTP(sess, buf[:n]); err == nil {
				sent.Add(1)
			}
		}
	}()

	fmt.Fprintf(os.Stderr, "rtp tunnel: udp %s -> %s, peer packets -> udp %s (Ctrl+C to stop)\n",
		args[1], label(cfg, peer), args[2])

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	clientDone := waitChannel(c)

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintf(os.Stderr, "\nsent=%d received=%d\n", sent.Load(), received.Load())
			return nil
		case err := <-clientDone:
			return err
		case <-ticker.C:
			fmt.Fprintf(os.Stderr, "sent=%d received=%d\n", sent.Load(), received.Load())
		}
	}
}

func waitChannel(c *client.Client) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- c.Wait() }()
	return ch
}

func cmdListen() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c, err := connect(ctx, cfg, ident)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	c.OnMessage(func(peer identity.Contact, text string) {
		fmt.Printf("[%s] %s\n", label(cfg, peer), text)
	})
	c.OnSession(func(peer identity.Contact) {
		fmt.Fprintf(os.Stderr, "* session established with %s\n", label(cfg, peer))
	})
	c.OnFileOffer(func(s *client.Session, offer client.FileOffer) {
		name := filepath.Base(offer.Name)
		if name == "" || name == "." {
			name = "file"
		}
		dst := filepath.Join(downloadsDir(), fmt.Sprintf("%d-%s", time.Now().Unix(), name))
		go func() {
			fmt.Fprintf(os.Stderr, "* receiving %s (%d bytes)\n", name, offer.Size)
			if err := c.AcceptFile(context.Background(), s, offer, dst); err != nil {
				fmt.Fprintf(os.Stderr, "* receive %s failed: %v\n", name, err)
				return
			}
			fmt.Printf("[file] %s -> %s\n", name, dst)
		}()
	})

	fmt.Fprintf(os.Stderr, "listening as %s on %s (Ctrl+C to stop)\n", id.Group(id.Encode(c.DeviceID())), cfg.Relay)
	<-ctx.Done()
	fmt.Fprintln(os.Stderr, "stopped")
	return nil
}
