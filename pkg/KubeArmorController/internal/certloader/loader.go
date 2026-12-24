// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package certloader reloads serving certificates without filesystem watchers.
package certloader

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// DefaultPollInterval matches controller-runtime's certificate polling interval.
const DefaultPollInterval = 10 * time.Second

// Loader caches a certificate for TLS handshakes and polls its files for updates.
// It implements manager.LeaderElectionRunnable so every replica reloads its own
// certificate, including replicas that have not acquired the leader lease.
type Loader struct {
	certPath string
	keyPath  string
	interval time.Duration
	log      logr.Logger
	current  atomic.Pointer[tls.Certificate]

	// Serialize reloads without blocking handshakes on filesystem operations.
	mu      sync.Mutex
	certPEM []byte
	keyPEM  []byte
}

// New loads the initial certificate and key. Missing or malformed initial TLS
// material is a startup error. Validity dates affect readiness, not startup, so
// clock skew cannot turn a parseable certificate into a startup failure.
func New(certPath, keyPath string, interval time.Duration, log logr.Logger) (*Loader, error) {
	if interval <= 0 {
		return nil, fmt.Errorf("certificate poll interval must be positive")
	}
	loader := &Loader{
		certPath: certPath,
		keyPath:  keyPath,
		interval: interval,
		log:      log.WithValues("cert", certPath, "key", keyPath),
	}
	if err := loader.reload(); err != nil {
		return nil, fmt.Errorf("load initial TLS certificate: %w", err)
	}
	if err := loader.CheckCertificate(nil); err != nil {
		loader.log.Error(err, "Initial TLS certificate is outside its validity period; certificate readiness is false",
			"notBefore", loader.current.Load().Leaf.NotBefore, "notAfter", loader.current.Load().Leaf.NotAfter)
	}
	return loader, nil
}

// GetCertificate serves the cached certificate without opening files or creating
// inotify instances. Published certificates are immutable.
func (l *Loader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return l.current.Load(), nil
}

// CheckCertificate reports when the cached certificate can no longer be used.
// A failed reload does not make a still-valid cached certificate unready.
func (l *Loader) CheckCertificate(_ *http.Request) error {
	return checkValidity(l.current.Load(), time.Now())
}

// NeedLeaderElection ensures certificate polling runs on every replica.
func (l *Loader) NeedLeaderElection() bool { return false }

// Start polls until the manager stops. Failed updates retain the last valid
// certificate and are retried on the next tick; they do not stop the manager.
func (l *Loader) Start(ctx context.Context) error {
	l.log.Info("Starting TLS certificate polling without filesystem watchers", "interval", l.interval)
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := l.reload(); err != nil {
				l.log.Error(err, "Unable to reload TLS certificate; retaining last valid certificate",
					"cachedCertificateNotAfter", l.current.Load().Leaf.NotAfter)
			}
		}
	}
}

func (l *Loader) reload() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Reopen the mounted paths on every poll. Projected Secret updates replace
	// the ..data symlink; holding an open file would keep reading the old version.
	certPEM, err := os.ReadFile(l.certPath)
	if err != nil {
		return fmt.Errorf("read certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(l.keyPath)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	if bytes.Equal(certPEM, l.certPEM) && bytes.Equal(keyPEM, l.keyPEM) {
		return checkValidity(l.current.Load(), time.Now())
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse certificate/key pair: %w", err)
	}
	// Populate Leaf even when GODEBUG=x509keypairleaf=0 is set.
	if certificate.Leaf == nil {
		certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse leaf certificate: %w", err)
		}
	}
	// At startup there is no cached pair to fall back to. Load a parseable pair
	// and leave date validity to readiness instead of exiting on clock skew.
	// During rotation retain the previous pair until the replacement is usable.
	if l.current.Load() != nil {
		if err := checkValidity(&certificate, time.Now()); err != nil {
			return err
		}
	}

	// Publish a complete parsed pair. A Secret rotation can happen between
	// the two reads; a mismatched pair is retried while the previous pair serves.
	l.current.Store(&certificate)
	l.certPEM, l.keyPEM = certPEM, keyPEM
	l.log.Info("Loaded TLS certificate", "notAfter", certificate.Leaf.NotAfter)
	return nil
}

func checkValidity(certificate *tls.Certificate, now time.Time) error {
	if certificate == nil || certificate.Leaf == nil {
		return fmt.Errorf("no TLS certificate loaded")
	}
	if now.Before(certificate.Leaf.NotBefore) {
		return fmt.Errorf("TLS certificate is not valid before %s", certificate.Leaf.NotBefore)
	}
	if !now.Before(certificate.Leaf.NotAfter) {
		return fmt.Errorf("TLS certificate expired at %s", certificate.Leaf.NotAfter)
	}
	return nil
}
