// Package config loads relayd's JSON configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Peer is another relay this relay federates with.
type Peer struct {
	// Addr is host:port of the peer's DTLS listener for relays.
	Addr string `json:"addr"`
	// DeviceAddr is the peer's device-facing listener, advertised to others.
	DeviceAddr string `json:"device_addr,omitempty"`
	// Fingerprint is the SHA-256 of the peer's certificate, colon separated.
	Fingerprint string `json:"fingerprint"`
	// RelayID is an optional human readable label.
	RelayID string `json:"relay_id,omitempty"`
}

// Limits bounds relay resource usage. Zero values are replaced by defaults.
type Limits struct {
	RegisterTTLSeconds      int     `json:"register_ttl_seconds"`
	RouteTTLSeconds         int     `json:"route_ttl_seconds"`
	IdleTimeoutSeconds      int     `json:"idle_timeout_seconds"`
	MaxConnsPerIP           int     `json:"max_conns_per_ip"`
	MaxConnsTotal           int     `json:"max_conns_total"`
	HandshakePerSecondPerIP float64 `json:"handshake_per_second_per_ip"`
	HandshakeBurstPerIP     float64 `json:"handshake_burst_per_ip"`
	PacketsPerSecondPerIP   float64 `json:"packets_per_second_per_ip"`
	PacketsBurstPerIP       float64 `json:"packets_burst_per_ip"`
}

// Config is the root configuration document.
type Config struct {
	Listen     string `json:"listen"`
	PeerListen string `json:"peer_listen"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	Peers      []Peer `json:"peers"`
	Limits     Limits `json:"limits"`
}

// Default returns a configuration with every field populated.
func Default() *Config {
	return &Config{
		Listen:     "0.0.0.0:4433",
		PeerListen: "0.0.0.0:4434",
		CertFile:   "relay.crt",
		KeyFile:    "relay.key",
		Limits: Limits{
			RegisterTTLSeconds:      30,
			RouteTTLSeconds:         60,
			IdleTimeoutSeconds:      45,
			MaxConnsPerIP:           8,
			MaxConnsTotal:           10000,
			HandshakePerSecondPerIP: 2,
			HandshakeBurstPerIP:     4,
			PacketsPerSecondPerIP:   500,
			PacketsBurstPerIP:       1000,
		},
	}
}

// Load reads a JSON configuration file and applies defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	// Windows editors often save JSON with a UTF-8 BOM.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	return cfg, nil
}

// ApplyDefaults fills zero values with defaults and validates required fields.
func (c *Config) ApplyDefaults() {
	def := Default()
	if c.Listen == "" {
		c.Listen = def.Listen
	}
	if c.PeerListen == "" {
		c.PeerListen = def.PeerListen
	}
	if c.CertFile == "" {
		c.CertFile = def.CertFile
	}
	if c.KeyFile == "" {
		c.KeyFile = def.KeyFile
	}
	if c.Limits.RegisterTTLSeconds <= 0 {
		c.Limits.RegisterTTLSeconds = def.Limits.RegisterTTLSeconds
	}
	if c.Limits.RouteTTLSeconds <= 0 {
		c.Limits.RouteTTLSeconds = def.Limits.RouteTTLSeconds
	}
	if c.Limits.IdleTimeoutSeconds <= 0 {
		c.Limits.IdleTimeoutSeconds = def.Limits.IdleTimeoutSeconds
	}
	if c.Limits.MaxConnsPerIP <= 0 {
		c.Limits.MaxConnsPerIP = def.Limits.MaxConnsPerIP
	}
	if c.Limits.MaxConnsTotal <= 0 {
		c.Limits.MaxConnsTotal = def.Limits.MaxConnsTotal
	}
	if c.Limits.HandshakePerSecondPerIP <= 0 {
		c.Limits.HandshakePerSecondPerIP = def.Limits.HandshakePerSecondPerIP
	}
	if c.Limits.HandshakeBurstPerIP <= 0 {
		c.Limits.HandshakeBurstPerIP = def.Limits.HandshakeBurstPerIP
	}
	if c.Limits.PacketsPerSecondPerIP <= 0 {
		c.Limits.PacketsPerSecondPerIP = def.Limits.PacketsPerSecondPerIP
	}
	if c.Limits.PacketsBurstPerIP <= 0 {
		c.Limits.PacketsBurstPerIP = def.Limits.PacketsBurstPerIP
	}
}

// Validate checks fields that must be present.
func (c *Config) Validate() error {
	if c.Listen == "" {
		return errors.New("config: listen is required")
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("config: cert_file and key_file are required")
	}
	for i, p := range c.Peers {
		if p.Addr == "" {
			return fmt.Errorf("config: peers[%d].addr is required", i)
		}
		if p.Fingerprint == "" {
			return fmt.Errorf("config: peers[%d].fingerprint is required", i)
		}
	}
	return nil
}

// RegisterTTL is the registration lifetime.
func (c *Config) RegisterTTL() time.Duration {
	return time.Duration(c.Limits.RegisterTTLSeconds) * time.Second
}

// RouteTTL is the route lifetime.
func (c *Config) RouteTTL() time.Duration {
	return time.Duration(c.Limits.RouteTTLSeconds) * time.Second
}

// IdleTimeout is how long a connection may stay silent.
func (c *Config) IdleTimeout() time.Duration {
	return time.Duration(c.Limits.IdleTimeoutSeconds) * time.Second
}
