package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"atomnet/core/appstate"
	"atomnet/core/client"
	"atomnet/core/identity"
)

//go:embed static/index.html
var uiFiles embed.FS

type uiEvent struct {
	Type  string `json:"type"`
	Peer  string `json:"peer,omitempty"`
	Text  string `json:"text,omitempty"`
	File  string `json:"file,omitempty"`
	Size  int64  `json:"size,omitempty"`
	Error string `json:"error,omitempty"`
}

type uiServer struct {
	cfgMu sync.Mutex
	cfg   *config
	ident *identity.Identity
	log   *slog.Logger
	token string

	clientMu  sync.Mutex
	client    *client.Client
	connected bool
	lastErr   string

	statsMu sync.Mutex
	sent    int
	recv    int
	files   int

	subsMu sync.Mutex
	subs   map[chan []byte]struct{}
}

func cmdUI(args []string) error {
	flags := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := flags.String("addr", "127.0.0.1:8787", "web UI listen address")
	token := flags.String("token", "", "require this token on the first request")
	dataDir := flags.String("data", "", "override the data directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dataDir != "" {
		_ = os.Setenv(appstate.EnvHome, *dataDir)
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	s := &uiServer{
		cfg:   cfg,
		ident: ident,
		log:   slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		token: *token,
		subs:  make(map[chan []byte]struct{}),
	}
	if err := s.connect(); err != nil {
		s.setErr(err)
		fmt.Fprintf(os.Stderr, "warning: %v (configure the relay in the UI)\n", err)
	}

	mux := http.NewServeMux()
	s.routes(mux)

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	if host, _, err := net.SplitHostPort(ln.Addr().String()); err == nil && host != "127.0.0.1" && host != "::1" {
		fmt.Fprintf(os.Stderr, "warning: UI is bound to %s; anyone who can reach it controls this identity\n", ln.Addr())
	}
	fmt.Printf("atomnet ui: http://%s\n", ln.Addr())

	server := &http.Server{Handler: s.withToken(mux), ReadHeaderTimeout: 10 * time.Second}
	return server.Serve(ln)
}

// withToken protects a loopback-only UI from other apps on the same device.
// The first request carries ?token=..., which is exchanged for a cookie.
func (s *uiServer) withToken(next http.Handler) http.Handler {
	if s.token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(v string) bool {
			return subtle.ConstantTimeCompare([]byte(v), []byte(s.token)) == 1
		}

		if c, err := r.Cookie("atomnet_token"); err == nil && ok(c.Value) {
			next.ServeHTTP(w, r)
			return
		}
		if q := r.URL.Query().Get("token"); q != "" && ok(q) {
			http.SetCookie(w, &http.Cookie{
				Name:     "atomnet_token",
				Value:    s.token,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			clean := *r.URL
			query := clean.Query()
			query.Del("token")
			clean.RawQuery = query.Encode()
			http.Redirect(w, r, clean.String(), http.StatusFound)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

func (s *uiServer) routes(mux *http.ServeMux) {
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/relay", s.handleRelay)
	mux.HandleFunc("/api/contacts", s.handleContacts)
	mux.HandleFunc("/api/send", s.handleSend)
	mux.HandleFunc("/api/sendfile", s.handleSendFile)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/doctor", s.handleDoctor)
	mux.Handle("/downloads/", http.StripPrefix("/downloads/", http.FileServer(http.Dir(downloadsDir()))))
}

func (s *uiServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFiles.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "ui asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *uiServer) connect() error {
	s.cfgMu.Lock()
	cfg := s.cfg
	s.cfgMu.Unlock()

	if cfg.Relay == "" || cfg.RelayFingerprint == "" {
		return errors.New("relay not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := client.Dial(ctx, cfg.Relay, cfg.RelayFingerprint, s.ident, s.log)
	if err != nil {
		return err
	}

	c.OnMessage(func(peer identity.Contact, text string) {
		s.statsMu.Lock()
		s.recv++
		s.statsMu.Unlock()
		s.broadcast(uiEvent{Type: "message", Peer: peer.ID(), Text: text})
	})
	c.OnSession(func(peer identity.Contact) {
		s.broadcast(uiEvent{Type: "session", Peer: peer.ID()})
	})
	c.OnFileOffer(func(sess *client.Session, offer client.FileOffer) {
		go s.receiveFile(c, sess, offer)
	})

	s.clientMu.Lock()
	old := s.client
	s.client = c
	s.connected = true
	s.lastErr = ""
	s.clientMu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	go func() {
		err := c.Wait()
		s.clientMu.Lock()
		if s.client == c {
			s.client = nil
			s.connected = false
		}
		s.clientMu.Unlock()
		if err != nil && !errors.Is(err, client.ErrClosed) {
			s.setErr(err)
		}
		s.broadcast(uiEvent{Type: "status"})
	}()

	s.broadcast(uiEvent{Type: "status"})
	return nil
}

func (s *uiServer) receiveFile(c *client.Client, sess *client.Session, offer client.FileOffer) {
	name := filepath.Base(offer.Name)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "file"
	}
	dst := filepath.Join(downloadsDir(), fmt.Sprintf("%d-%s", time.Now().Unix(), name))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if err := c.AcceptFile(ctx, sess, offer, dst); err != nil {
		s.broadcast(uiEvent{Type: "status", Error: "接收文件失败: " + err.Error()})
		return
	}
	s.statsMu.Lock()
	s.files++
	s.statsMu.Unlock()
	s.broadcast(uiEvent{Type: "file", Peer: sess.Peer().ID(), File: filepath.Base(dst), Size: offer.Size})
}

func (s *uiServer) handleState(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	cfg := s.cfg
	s.cfgMu.Unlock()

	s.clientMu.Lock()
	connected := s.connected
	lastErr := s.lastErr
	s.clientMu.Unlock()

	s.statsMu.Lock()
	stats := map[string]int{"sent": s.sent, "received": s.recv, "files": s.files}
	s.statsMu.Unlock()

	contacts := make([]map[string]string, 0, len(cfg.Contacts))
	for _, c := range cfg.Contacts {
		contacts = append(contacts, map[string]string{"id": c.ID(), "name": c.Name})
	}
	sort.Slice(contacts, func(i, j int) bool { return contacts[i]["name"] < contacts[j]["name"] })

	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":         cfgDeviceID(s.ident),
		"contact":           s.ident.Contact(cfgContactName(cfg, s.ident)).String(),
		"relay":             cfg.Relay,
		"relay_fingerprint": cfg.RelayFingerprint,
		"connected":         connected,
		"last_error":        lastErr,
		"contacts":          contacts,
		"downloads":         listDownloads(),
		"stats":             stats,
	})
}

func (s *uiServer) handleRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Addr        string `json:"addr"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Addr == "" || req.Fingerprint == "" {
		writeError(w, http.StatusBadRequest, errors.New("addr and fingerprint are required"))
		return
	}

	s.cfgMu.Lock()
	s.cfg.Relay = req.Addr
	s.cfg.RelayFingerprint = req.Fingerprint
	err := saveConfig(s.cfg)
	s.cfgMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	if err := s.connect(); err != nil {
		s.setErr(err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) handleContacts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Contact string `json:"contact"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	contact, err := identity.ParseContact(req.Contact)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Name != "" {
		contact.Name = req.Name
	}

	s.cfgMu.Lock()
	s.cfg.Contacts[contact.ID()] = contact
	err = saveConfig(s.cfg)
	s.cfgMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": contact.ID(), "name": contact.Name})
}

func (s *uiServer) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Peer string `json:"peer"`
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	contact, err := s.contact(req.Peer)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Text == "" || len(req.Text) > client.MaxTextLen {
		writeError(w, http.StatusBadRequest, fmt.Errorf("text must be 1..%d bytes", client.MaxTextLen))
		return
	}

	c, sess, err := s.openSession(contact)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if err := c.SendText(sess, req.Text); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	s.statsMu.Lock()
	s.sent++
	s.statsMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) handleSendFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	peerID := r.FormValue("peer")
	contact, err := s.contact(peerID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	defer func() { _ = file.Close() }()

	tmp, err := os.CreateTemp("", "atomnet-upload-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := io.Copy(tmp, file); err != nil {
		_ = tmp.Close()
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	c, sess, err := s.openSession(contact)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	offer, err := c.SendFileNamed(ctx, sess, tmpName, header.Filename)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	s.statsMu.Lock()
	s.sent++
	s.files++
	s.statsMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"name": offer.Name, "size": offer.Size})
}

func (s *uiServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan []byte, 32)
	s.addSub(ch)
	defer s.removeSub(ch)

	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *uiServer) handleDoctor(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	cfg := s.cfg
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, runDoctor(s.ident, cfg))
}

func (s *uiServer) openSession(contact identity.Contact) (*client.Client, *client.Session, error) {
	s.clientMu.Lock()
	c := s.client
	s.clientMu.Unlock()
	if c == nil {
		return nil, nil, errors.New("not connected to a relay")
	}
	if sess, ok := c.SessionFor(contact.DeviceID); ok {
		return c, sess, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := c.OpenSession(ctx, contact)
	if err != nil {
		if errors.Is(err, client.ErrOffline) {
			return nil, nil, fmt.Errorf("%s is offline", contactName(contact))
		}
		return nil, nil, err
	}
	return c, sess, nil
}

func (s *uiServer) contact(encodedID string) (identity.Contact, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	c, ok := s.cfg.Contacts[encodedID]
	if !ok {
		return identity.Contact{}, errors.New("unknown contact")
	}
	return c, nil
}

func (s *uiServer) addSub(ch chan []byte) {
	s.subsMu.Lock()
	s.subs[ch] = struct{}{}
	s.subsMu.Unlock()
}

func (s *uiServer) removeSub(ch chan []byte) {
	s.subsMu.Lock()
	delete(s.subs, ch)
	s.subsMu.Unlock()
}

func (s *uiServer) broadcast(ev uiEvent) {
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	s.subsMu.Lock()
	for ch := range s.subs {
		select {
		case ch <- data:
		default:
		}
	}
	s.subsMu.Unlock()
}

func (s *uiServer) setErr(err error) {
	if err == nil {
		return
	}
	s.clientMu.Lock()
	s.lastErr = err.Error()
	s.clientMu.Unlock()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func cfgDeviceID(ident *identity.Identity) string {
	return ident.DeviceIDString()
}

func cfgContactName(cfg *config, ident *identity.Identity) string {
	if c, ok := cfg.Contacts[ident.DeviceIDString()]; ok {
		return c.Name
	}
	return ""
}

func contactName(c identity.Contact) string {
	if c.Name != "" {
		return c.Name
	}
	return c.ID()
}

func listDownloads() []map[string]any {
	entries, err := os.ReadDir(downloadsDir())
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"name": e.Name(), "size": info.Size()})
	}
	return out
}
