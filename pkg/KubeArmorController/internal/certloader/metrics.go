// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package certloader

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/go-logr/logr"
	certutil "k8s.io/client-go/util/cert"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// ConfigureMetrics prevents the optional HTTPS metrics endpoint from creating a
// certificate watcher. Mounted certificate pairs get their own polling loader;
// absent files keep controller-runtime's self-signed certificate behavior.
// A returned loader must be registered with the manager.
func ConfigureMetrics(options *metricsserver.Options, log logr.Logger) (*Loader, error) {
	if options.BindAddress == "0" || !options.SecureServing {
		return nil, nil
	}
	// Match controller-runtime's defaults, without sharing the webhook's key pair.
	certDir, certName, keyName := options.CertDir, options.CertName, options.KeyName
	if certDir == "" {
		certDir = filepath.Join(os.TempDir(), "k8s-metrics-server", "serving-certs")
	}
	if certName == "" {
		certName = "tls.crt"
	}
	if keyName == "" {
		keyName = "tls.key"
	}
	certPath, keyPath := filepath.Join(certDir, certName), filepath.Join(certDir, keyName)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if !os.IsNotExist(certErr) && !os.IsNotExist(keyErr) {
		loader, err := New(certPath, keyPath, DefaultPollInterval, log)
		if err != nil {
			return nil, err
		}
		options.TLSOpts = append(options.TLSOpts, func(config *tls.Config) {
			config.GetCertificate = loader.GetCertificate
		})
		return loader, nil
	}

	// Install the self-signed pair explicitly so files appearing between setup
	// and server startup cannot activate controller-runtime's inotify watcher.
	certPEM, keyPEM, err := certutil.GenerateSelfSignedCertKeyWithFixtures("localhost", []net.IP{{127, 0, 0, 1}}, nil, "")
	if err != nil {
		return nil, fmt.Errorf("generate metrics TLS certificate: %w", err)
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse metrics TLS certificate: %w", err)
	}
	options.TLSOpts = append(options.TLSOpts, func(config *tls.Config) {
		config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &certificate, nil
		}
	})
	return nil, nil
}
