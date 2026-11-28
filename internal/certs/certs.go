// Package certs creates and loads the self-signed certificate used by a relay
// to authenticate itself to clients and to peer relays.
//
// Identity is pinned by fingerprint: configuration carries the SHA-256 of the
// certificate DER bytes, and a peer whose certificate does not match is
// rejected. There is deliberately no CA and no trust-on-first-use.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Validity is how long a generated relay certificate is valid for.
const Validity = 10 * 365 * 24 * time.Hour

// Fingerprint returns the SHA-256 of DER bytes as colon separated upper case
// hex, which is the form users copy into configuration files.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}

// FingerprintBytes returns the raw SHA-256 digest of DER bytes.
func FingerprintBytes(der []byte) [32]byte {
	return sha256.Sum256(der)
}

// ParseFingerprint converts a colon separated hex fingerprint into raw bytes.
func ParseFingerprint(s string) ([32]byte, error) {
	var out [32]byte

	clean := strings.Map(func(r rune) rune {
		switch r {
		case ':', ' ', '-', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("certs: parse fingerprint: %w", err)
	}
	if len(raw) != len(out) {
		return out, fmt.Errorf("certs: fingerprint must be %d bytes, got %d", len(out), len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// ShortFingerprint returns the first 8 bytes of the certificate fingerprint.
// This is what fits in a FOUND packet's RelayID field.
func ShortFingerprint(fp string) ([8]byte, error) {
	var out [8]byte
	clean := strings.ReplaceAll(fp, ":", "")
	clean = strings.ReplaceAll(clean, " ", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("certs: bad fingerprint: %w", err)
	}
	if len(raw) < len(out) {
		return out, errors.New("certs: fingerprint too short")
	}
	copy(out[:], raw[:len(out)])
	return out, nil
}

// Generate creates a self-signed ECDSA P-256 certificate.
func Generate(commonName string) (tls.Certificate, []byte, []byte, string, error) {
	var zero tls.Certificate

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return zero, nil, nil, "", fmt.Errorf("certs: generate key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return zero, nil, nil, "", fmt.Errorf("certs: serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"atomnet"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{commonName},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return zero, nil, nil, "", fmt.Errorf("certs: create certificate: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return zero, nil, nil, "", fmt.Errorf("certs: marshal key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return zero, nil, nil, "", fmt.Errorf("certs: build key pair: %w", err)
	}
	return cert, certPEM, keyPEM, Fingerprint(der), nil
}

// Load reads a certificate and key from disk and returns the pair plus the
// certificate fingerprint.
func Load(certFile, keyFile string) (tls.Certificate, string, error) {
	var zero tls.Certificate

	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return zero, "", fmt.Errorf("certs: read certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return zero, "", fmt.Errorf("certs: read key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return zero, "", fmt.Errorf("certs: parse key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return zero, "", errors.New("certs: certificate chain is empty")
	}
	return cert, Fingerprint(cert.Certificate[0]), nil
}

// Ensure loads the certificate if both files exist, otherwise generates a new
// self-signed pair and writes it. The boolean reports whether a new pair was
// created.
func Ensure(certFile, keyFile, commonName string) (tls.Certificate, string, bool, error) {
	var zero tls.Certificate

	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	if certErr == nil && keyErr == nil {
		cert, fp, err := Load(certFile, keyFile)
		return cert, fp, false, err
	}

	cert, certPEM, keyPEM, fp, err := Generate(commonName)
	if err != nil {
		return zero, "", false, err
	}
	if dir := filepath.Dir(certFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return zero, "", false, fmt.Errorf("certs: create directory: %w", err)
		}
	}
	if dir := filepath.Dir(keyFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return zero, "", false, fmt.Errorf("certs: create directory: %w", err)
		}
	}
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return zero, "", false, fmt.Errorf("certs: write certificate: %w", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return zero, "", false, fmt.Errorf("certs: write key: %w", err)
	}
	return cert, fp, true, nil
}

// VerifyPinned returns a DTLS verify callback that accepts exactly one
// certificate fingerprint. It is used by clients and peer relays.
func VerifyPinned(fingerprint string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	want := strings.ToUpper(strings.ReplaceAll(fingerprint, " ", ""))
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("certs: peer presented no certificate")
		}
		got := Fingerprint(rawCerts[0])
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("certs: certificate fingerprint mismatch: got %s want %s", got, want)
		}
		return nil
	}
}

// Sign signs msg with the private key of cert.
func Sign(cert tls.Certificate, msg []byte) ([]byte, error) {
	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("certs: certificate key is not ECDSA")
	}
	digest := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

// Verify checks a signature produced by Sign against a DER certificate.
func Verify(certDER, msg, sig []byte) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("certs: parse peer certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("certs: peer certificate key is not ECDSA")
	}
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("certs: signature verification failed")
	}
	return nil
}
