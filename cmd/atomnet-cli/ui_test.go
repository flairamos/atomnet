package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"atomnet/core/identity"
)

func newTestUIServer(t *testing.T) (*uiServer, *http.ServeMux) {
	t.Helper()
	t.Setenv("ATOMNET_HOME", t.TempDir())

	ident, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	peer, err := identity.Generate()
	if err != nil {
		t.Fatalf("peer identity: %v", err)
	}

	cfg := &config{
		Relay:            "relay.example.com:4433",
		RelayFingerprint: "AA:BB",
		Contacts:         map[string]identity.Contact{peer.Contact("bob").ID(): peer.Contact("bob")},
	}
	s := &uiServer{
		cfg:   cfg,
		ident: ident,
		subs:  make(map[chan []byte]struct{}),
	}
	mux := http.NewServeMux()
	s.routes(mux)
	return s, mux
}

func TestUIIndexAndState(t *testing.T) {
	_, mux := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("index status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "atomnet") {
		t.Fatal("index does not look like the UI")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("state status %d: %s", rec.Code, rec.Body.String())
	}

	var state struct {
		DeviceID string `json:"device_id"`
		Relay    string `json:"relay"`
		Contacts []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"contacts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
		t.Fatalf("state json: %v", err)
	}
	if state.DeviceID == "" || state.Relay == "" {
		t.Fatalf("state missing fields: %+v", state)
	}
	if len(state.Contacts) != 1 || state.Contacts[0].Name != "bob" {
		t.Fatalf("state contacts: %+v", state.Contacts)
	}
}

func TestUIAddContact(t *testing.T) {
	_, mux := newTestUIServer(t)

	peer, err := identity.Generate()
	if err != nil {
		t.Fatalf("peer: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"contact": peer.Contact("carol").String(), "name": "carol"})

	req := httptest.NewRequest(http.MethodPost, "/api/contacts", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add contact status %d: %s", rec.Code, rec.Body.String())
	}

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	saved, ok := cfg.Contacts[peer.Contact("carol").ID()]
	if !ok || saved.Name != "carol" {
		t.Fatalf("contact not saved: %+v", cfg.Contacts)
	}
}

func TestUIRejectsBadContact(t *testing.T) {
	_, mux := newTestUIServer(t)

	body, _ := json.Marshal(map[string]string{"contact": "not-a-contact"})
	req := httptest.NewRequest(http.MethodPost, "/api/contacts", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestTokenGate(t *testing.T) {
	s := &uiServer{token: "secret"}
	handler := s.withToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Missing token.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: got %d", rec.Code)
	}

	// Wrong token.
	req = httptest.NewRequest(http.MethodGet, "/?token=wrong", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d", rec.Code)
	}

	// Correct token is exchanged for a cookie and a redirect.
	req = httptest.NewRequest(http.MethodGet, "/?token=secret", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("correct token: got %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "atomnet_token" {
		t.Fatalf("expected atomnet_token cookie, got %v", cookies)
	}

	// The cookie is accepted on the next request.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie: got %d", rec.Code)
	}
}
