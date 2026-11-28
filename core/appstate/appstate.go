// Package appstate holds the on-disk layout and configuration shared by the
// CLI, the web UI and the desktop app.
package appstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"atomnet/core/identity"
)

// EnvHome overrides the data directory.
const EnvHome = "ATOMNET_HOME"

// Config is the persisted client configuration.
type Config struct {
	Relay            string                      `json:"relay"`
	RelayFingerprint string                      `json:"relay_fingerprint"`
	Contacts         map[string]identity.Contact `json:"contacts"`
}

// NewConfig returns an empty configuration.
func NewConfig() *Config {
	return &Config{Contacts: make(map[string]identity.Contact)}
}

// DataDir returns the directory holding identity.json, config.json and
// downloads/.
func DataDir() string {
	if d := os.Getenv(EnvHome); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "atomnet")
}

// IdentityPath is the private key file.
func IdentityPath() string { return filepath.Join(DataDir(), "identity.json") }

// ConfigPath is the configuration file.
func ConfigPath() string { return filepath.Join(DataDir(), "config.json") }

// DownloadsDir receives files accepted by the client.
func DownloadsDir() string { return filepath.Join(DataDir(), "downloads") }

// LoadConfig reads config.json, returning an empty config if it does not exist.
func LoadConfig() (*Config, error) {
	cfg := NewConfig()
	data, err := os.ReadFile(ConfigPath())
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigPath(), err)
	}
	if cfg.Contacts == nil {
		cfg.Contacts = make(map[string]identity.Contact)
	}
	return cfg, nil
}

// SaveConfig writes config.json with 0600 permissions.
func SaveConfig(cfg *Config) error {
	if err := os.MkdirAll(DataDir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ConfigPath(), data, 0o600)
}

// LoadIdentity loads the device identity, generating one when create is true
// and no identity exists yet.
func LoadIdentity(create bool) (*identity.Identity, error) {
	ident, err := identity.Load(IdentityPath())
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
	if err := ident.Save(IdentityPath()); err != nil {
		return nil, err
	}
	return ident, nil
}

// ContactName resolves a display name for a device id.
func ContactName(cfg *Config, encodedID string) string {
	if c, ok := cfg.Contacts[encodedID]; ok && c.Name != "" {
		return c.Name
	}
	return encodedID
}
