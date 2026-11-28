package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"atomnet/core/appstate"
	"atomnet/core/client"
	"atomnet/core/diag"
	"atomnet/core/identity"
)

// App is the Wails service bound to the frontend.
type App struct {
	ctx    context.Context
	log    *slog.Logger
	ctxSet bool

	mu        sync.Mutex
	cfg       *appstate.Config
	ident     *identity.Identity
	link      *client.Client
	connected bool
	lastErr   string
	stats     Stats
}

// Stats counts activity for the UI.
type Stats struct {
	Sent     int `json:"sent"`
	Received int `json:"received"`
	Files    int `json:"files"`
}

// ContactView is one saved contact.
type ContactView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// DownloadView is one received file.
type DownloadView struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// State is everything the frontend needs to render.
type State struct {
	DeviceID         string         `json:"device_id"`
	Contact          string         `json:"contact"`
	Relay            string         `json:"relay"`
	RelayFingerprint string         `json:"relay_fingerprint"`
	Connected        bool           `json:"connected"`
	Contacts         []ContactView  `json:"contacts"`
	Downloads        []DownloadView `json:"downloads"`
	Stats            Stats          `json:"stats"`
	LastError        string         `json:"last_error"`
}

// NewApp creates the service.
func NewApp() *App {
	return &App{log: newLogger()}
}

func newLogger() *slog.Logger {
	if err := os.MkdirAll(appstate.DataDir(), 0o700); err != nil {
		return slog.Default()
	}
	f, err := os.OpenFile(filepath.Join(appstate.DataDir(), "desktop.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return slog.Default()
	}
	return slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.ctxSet = true

	cfg, err := appstate.LoadConfig()
	if err != nil {
		a.setErr(err)
		cfg = appstate.NewConfig()
	}
	ident, err := appstate.LoadIdentity(true)
	if err != nil {
		a.setErr(err)
	}

	a.mu.Lock()
	a.cfg = cfg
	a.ident = ident
	a.mu.Unlock()

	go func() {
		if err := a.connectNow(); err != nil {
			a.log.Warn("initial connect failed", "err", err)
		}
	}()
}

func (a *App) shutdown(context.Context) {
	a.mu.Lock()
	c := a.link
	a.link = nil
	a.connected = false
	a.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (a *App) emit(name string, data any) {
	if a.ctxSet {
		wruntime.EventsEmit(a.ctx, name, data)
	}
}

func (a *App) connectNow() error {
	a.mu.Lock()
	cfg := a.cfg
	ident := a.ident
	a.mu.Unlock()

	if cfg == nil || ident == nil {
		return errors.New("配置或身份未初始化")
	}
	if cfg.Relay == "" || cfg.RelayFingerprint == "" {
		err := errors.New("中继未配置")
		a.setErr(err)
		a.emit("status", map[string]string{"error": err.Error()})
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := client.Dial(ctx, cfg.Relay, cfg.RelayFingerprint, ident, a.log)
	if err != nil {
		a.setErr(err)
		a.emit("status", map[string]string{"error": err.Error()})
		return err
	}

	c.OnMessage(func(peer identity.Contact, text string) {
		a.mu.Lock()
		a.stats.Received++
		a.mu.Unlock()
		a.emit("message", map[string]string{"peer": peer.ID(), "text": text})
	})
	c.OnSession(func(peer identity.Contact) {
		a.emit("session", map[string]string{"peer": peer.ID()})
	})
	c.OnFileOffer(func(sess *client.Session, offer client.FileOffer) {
		go a.receiveFile(c, sess, offer)
	})

	a.mu.Lock()
	old := a.link
	a.link = c
	a.connected = true
	a.lastErr = ""
	a.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}

	go func() {
		waitErr := c.Wait()
		a.mu.Lock()
		if a.link == c {
			a.link = nil
			a.connected = false
		}
		a.mu.Unlock()
		if waitErr != nil && !errors.Is(waitErr, client.ErrClosed) {
			a.setErr(waitErr)
		}
		a.emit("status", map[string]string{})
	}()

	a.emit("status", map[string]string{})
	return nil
}

func (a *App) receiveFile(c *client.Client, sess *client.Session, offer client.FileOffer) {
	name := filepath.Base(offer.Name)
	if name == "" || name == "." {
		name = "file"
	}
	dst := filepath.Join(appstate.DownloadsDir(), fmt.Sprintf("%d-%s", time.Now().Unix(), name))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if err := c.AcceptFile(ctx, sess, offer, dst); err != nil {
		a.setErr(err)
		a.emit("status", map[string]string{"error": err.Error()})
		return
	}

	a.mu.Lock()
	a.stats.Received++
	a.stats.Files++
	a.mu.Unlock()
	a.emit("file", map[string]any{
		"peer": sess.Peer().ID(),
		"file": filepath.Base(dst),
		"size": offer.Size,
	})
}

func (a *App) setErr(err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	a.lastErr = err.Error()
	a.mu.Unlock()
}

// State returns the current UI state.
func (a *App) State() State {
	a.mu.Lock()
	cfg := a.cfg
	ident := a.ident
	connected := a.connected
	lastErr := a.lastErr
	stats := a.stats
	a.mu.Unlock()

	state := State{
		Connected: connected,
		Stats:     stats,
		LastError: lastErr,
	}
	if cfg != nil {
		state.Relay = cfg.Relay
		state.RelayFingerprint = cfg.RelayFingerprint
		for _, c := range cfg.Contacts {
			state.Contacts = append(state.Contacts, ContactView{ID: c.ID(), Name: c.Name})
		}
		sort.Slice(state.Contacts, func(i, j int) bool {
			if state.Contacts[i].Name == state.Contacts[j].Name {
				return state.Contacts[i].ID < state.Contacts[j].ID
			}
			return state.Contacts[i].Name < state.Contacts[j].Name
		})
	}
	if ident != nil {
		state.DeviceID = ident.DeviceIDString()
		state.Contact = ident.Contact("").String()
	}
	state.Downloads = listDownloads()
	return state
}

// SetRelay saves the relay configuration and reconnects.
func (a *App) SetRelay(addr, fingerprint string) error {
	if addr == "" || fingerprint == "" {
		return errors.New("中继地址和指纹都必填")
	}

	a.mu.Lock()
	a.cfg.Relay = addr
	a.cfg.RelayFingerprint = fingerprint
	cfg := a.cfg
	a.mu.Unlock()

	if err := appstate.SaveConfig(cfg); err != nil {
		return err
	}

	a.mu.Lock()
	old := a.link
	a.link = nil
	a.connected = false
	a.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	return a.connectNow()
}

// AddContact parses and saves a contact card.
func (a *App) AddContact(card, name string) error {
	contact, err := identity.ParseContact(card)
	if err != nil {
		return err
	}
	if name != "" {
		contact.Name = name
	}

	a.mu.Lock()
	a.cfg.Contacts[contact.ID()] = contact
	cfg := a.cfg
	a.mu.Unlock()

	return appstate.SaveConfig(cfg)
}

// SendText sends a text message to a saved contact.
func (a *App) SendText(peer, text string) error {
	if text == "" {
		return errors.New("消息不能为空")
	}
	if len(text) > client.MaxTextLen {
		return fmt.Errorf("消息超过 %d 字节", client.MaxTextLen)
	}

	c, sess, err := a.session(peer)
	if err != nil {
		return err
	}
	if err := c.SendText(sess, text); err != nil {
		return err
	}

	a.mu.Lock()
	a.stats.Sent++
	a.mu.Unlock()
	return nil
}

// SendResult describes a file that was offered to a peer.
type SendResult struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// PickAndSendFile opens a file dialog and sends the chosen file.
func (a *App) PickAndSendFile(peer string) (SendResult, error) {
	var result SendResult

	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{Title: "选择要发送的文件"})
	if err != nil {
		return result, err
	}
	if path == "" {
		return result, nil
	}

	c, sess, err := a.session(peer)
	if err != nil {
		return result, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	offer, err := c.SendFileNamed(ctx, sess, path, filepath.Base(path))
	if err != nil {
		return result, err
	}

	a.mu.Lock()
	a.stats.Sent++
	a.stats.Files++
	a.mu.Unlock()

	return SendResult{Name: offer.Name, Size: offer.Size}, nil
}

// Doctor runs the same checks as `atomnet-cli doctor`.
func (a *App) Doctor() []diag.Check {
	a.mu.Lock()
	cfg := a.cfg
	ident := a.ident
	a.mu.Unlock()
	return diag.Run(ident, cfg)
}

// OpenDownload opens a received file with the OS default handler.
func (a *App) OpenDownload(name string) error {
	path := filepath.Join(appstate.DownloadsDir(), filepath.Base(name))
	if _, err := os.Stat(path); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("cmd", "/c", "start", "", path).Start()
	case "darwin":
		return exec.Command("open", path).Start()
	default:
		return exec.Command("xdg-open", path).Start()
	}
}

func (a *App) session(peer string) (*client.Client, *client.Session, error) {
	a.mu.Lock()
	cfg := a.cfg
	c := a.link
	a.mu.Unlock()

	if c == nil {
		return nil, nil, errors.New("未连接到中继")
	}
	if cfg == nil {
		return nil, nil, errors.New("配置未加载")
	}
	contact, ok := cfg.Contacts[peer]
	if !ok {
		return nil, nil, errors.New("未知联系人")
	}
	if sess, ok := c.SessionFor(contact.DeviceID); ok {
		return c, sess, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := c.OpenSession(ctx, contact)
	if err != nil {
		if errors.Is(err, client.ErrOffline) {
			return nil, nil, fmt.Errorf("%s 不在线", contactName(contact))
		}
		return nil, nil, err
	}
	return c, sess, nil
}

func contactName(c identity.Contact) string {
	if c.Name != "" {
		return c.Name
	}
	return c.ID()
}

func listDownloads() []DownloadView {
	entries, err := os.ReadDir(appstate.DownloadsDir())
	if err != nil {
		return nil
	}
	out := make([]DownloadView, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, DownloadView{Name: e.Name(), Size: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}
