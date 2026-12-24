// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package certloader

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

type testPair struct {
	cert, key []byte
	pair      tls.Certificate
}

func newTestPair(t *testing.T, notBefore, notAfter time.Time) testPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: notBefore, NotAfter: notAfter,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair := testPair{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
	pair.pair, err = tls.X509KeyPair(pair.cert, pair.key)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func validTestPair(t *testing.T) testPair {
	t.Helper()
	return newTestPair(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func (pair testPair) write(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"tls.crt": pair.cert, "tls.key": pair.key} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func newTestLoader(t *testing.T, dir string) *Loader {
	t.Helper()
	loader, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), 10*time.Millisecond, logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	return loader
}

func eventually(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition was not satisfied")
}

func TestRejectInvalidInitialCertificate(t *testing.T) {
	valid, other := validTestPair(t), validTestPair(t)
	for _, tc := range []struct {
		name     string
		pair     testPair
		remove   string
		interval time.Duration
	}{
		{name: "missing certificate", pair: valid, remove: "tls.crt", interval: time.Second},
		{name: "missing key", pair: valid, remove: "tls.key", interval: time.Second},
		{name: "malformed PEM", pair: testPair{cert: []byte("invalid"), key: valid.key}, interval: time.Second},
		{name: "mismatched key", pair: testPair{cert: valid.cert, key: other.key}, interval: time.Second},
		{name: "zero interval", pair: valid},
		{name: "negative interval", pair: valid, interval: -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.pair.write(t, dir)
			if tc.remove != "" {
				if err := os.Remove(filepath.Join(dir, tc.remove)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), tc.interval, logr.Discard()); err == nil {
				t.Fatal("invalid initial configuration was accepted")
			}
		})
	}
}

func TestInitialCertificateClockSkew(t *testing.T) {
	for _, lag := range []time.Duration{time.Second, 500 * time.Millisecond, time.Millisecond} {
		t.Run(lag.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Certificates encode whole-second timestamps. Move the fake node
				// clock just before NotBefore to exercise subsecond skew precisely.
				notBefore := time.Now().Add(2 * time.Second).Truncate(time.Second)
				pair := newTestPair(t, notBefore, notBefore.Add(time.Hour))
				dir := t.TempDir()
				pair.write(t, dir)
				time.Sleep(time.Until(notBefore) - lag)
				loader := newTestLoader(t, dir)
				if err := loader.CheckCertificate(nil); err == nil {
					t.Fatal("not-yet-valid initial certificate was ready")
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- loader.Start(ctx) }()
				synctest.Wait()
				time.Sleep(lag)
				synctest.Wait()
				if err := loader.CheckCertificate(nil); err != nil {
					t.Fatalf("certificate did not become ready when the clock reached NotBefore: %v", err)
				}
				select {
				case err := <-done:
					t.Fatalf("polling stopped while waiting for certificate validity: %v", err)
				default:
				}
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestInitialExpiredCertificateRecoversWithoutRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		expired := newTestPair(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		expired.write(t, dir)
		loader := newTestLoader(t, dir)
		if err := loader.CheckCertificate(nil); err == nil {
			t.Fatal("expired initial certificate was ready")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- loader.Start(ctx) }()
		synctest.Wait()
		time.Sleep(3 * loader.interval)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("expired certificate stopped polling: %v", err)
		default:
		}
		replacement := validTestPair(t)
		replacement.write(t, dir)
		time.Sleep(loader.interval)
		synctest.Wait()
		if err := loader.CheckCertificate(nil); err != nil {
			t.Fatalf("usable replacement did not restore readiness: %v", err)
		}
		certificate, _ := loader.GetCertificate(nil)
		if !bytes.Equal(certificate.Certificate[0], replacement.pair.Certificate[0]) {
			t.Fatal("replacement was not loaded")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestFutureRotationKeepsValidCertificateUntilNotBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		first := validTestPair(t)
		first.write(t, dir)
		loader := newTestLoader(t, dir)
		notBefore := time.Now().Add(time.Second)
		replacement := newTestPair(t, notBefore, notBefore.Add(time.Hour))
		replacement.write(t, dir)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- loader.Start(ctx) }()
		synctest.Wait()
		time.Sleep(time.Until(notBefore) - time.Millisecond)
		synctest.Wait()
		certificate, _ := loader.GetCertificate(nil)
		if !bytes.Equal(certificate.Certificate[0], first.pair.Certificate[0]) {
			t.Fatal("not-yet-valid rotation discarded the valid cached certificate")
		}
		if err := loader.CheckCertificate(nil); err != nil {
			t.Fatalf("usable cached certificate should remain ready: %v", err)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		certificate, _ = loader.GetCertificate(nil)
		if !bytes.Equal(certificate.Certificate[0], replacement.pair.Certificate[0]) {
			t.Fatal("rotation was not adopted when the clock reached NotBefore")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestReloadRetainsLastValidCertificate(t *testing.T) {
	dir := t.TempDir()
	first, second := validTestPair(t), validTestPair(t)
	first.write(t, dir)
	loader := newTestLoader(t, dir)
	original, _ := loader.GetCertificate(nil)
	if err := loader.reload(); err != nil {
		t.Fatal(err)
	}
	if same, _ := loader.GetCertificate(nil); same != original {
		t.Fatal("unchanged files replaced the cached certificate")
	}

	expired := newTestPair(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	for _, tc := range []struct {
		name string
		pair testPair
	}{
		{"mismatched rotation", testPair{cert: second.cert, key: first.key}},
		{"malformed update", testPair{cert: []byte("invalid"), key: second.key}},
		{"expired update", expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.pair.write(t, dir)
			if err := loader.reload(); err == nil {
				t.Fatal("invalid replacement accepted")
			}
			if cached, _ := loader.GetCertificate(nil); cached != original {
				t.Fatal("failed reload discarded the cached certificate")
			}
			if err := loader.CheckCertificate(nil); err != nil {
				t.Fatalf("still-valid cached certificate should remain ready: %v", err)
			}
		})
	}
	if err := os.Remove(filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	if err := loader.reload(); err == nil {
		t.Fatal("missing key was accepted")
	}
	if cached, _ := loader.GetCertificate(nil); cached != original {
		t.Fatal("missing key discarded the cached certificate")
	}
	second.write(t, dir)
	if err := loader.reload(); err != nil {
		t.Fatal(err)
	}
	if cached, _ := loader.GetCertificate(nil); !bytes.Equal(cached.Certificate[0], second.pair.Certificate[0]) {
		t.Fatal("valid replacement was not loaded after failed updates")
	}
}

func switchSecret(t *testing.T, dir, version string, pair testPair) {
	t.Helper()
	pair.write(t, filepath.Join(dir, version))
	if err := os.Symlink(version, filepath.Join(dir, "..data-next")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "..data-next"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
}

func TestPollingFollowsSecretRotationAndStops(t *testing.T) {
	dir := t.TempDir()
	first, second, third := validTestPair(t), validTestPair(t), validTestPair(t)
	switchSecret(t, dir, "v1", first)
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	loader := newTestLoader(t, dir)
	if loader.NeedLeaderElection() {
		t.Fatal("standby replicas must poll certificates too")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- loader.Start(ctx) }()
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for ctx.Err() == nil {
				certificate, err := loader.GetCertificate(nil)
				if err != nil || certificate == nil || certificate.Leaf == nil {
					t.Error("concurrent reader received invalid cached certificate")
					return
				}
			}
		})
	}
	switchSecret(t, dir, "v2", second)
	eventually(t, func() bool {
		certificate, _ := loader.GetCertificate(nil)
		return bytes.Equal(certificate.Certificate[0], second.pair.Certificate[0])
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("certificate polling did not stop")
	}
	readers.Wait()
	switchSecret(t, dir, "v3", third)
	time.Sleep(3 * loader.interval)
	certificate, _ := loader.GetCertificate(nil)
	if !bytes.Equal(certificate.Certificate[0], second.pair.Certificate[0]) {
		t.Fatal("certificate was reloaded after polling stopped")
	}
}

func TestCertificateValidityBoundaries(t *testing.T) {
	pair := validTestPair(t)
	for _, tc := range []struct {
		now   time.Time
		valid bool
	}{
		{pair.pair.Leaf.NotBefore.Add(-time.Nanosecond), false},
		{pair.pair.Leaf.NotBefore, true},
		{pair.pair.Leaf.NotAfter.Add(-time.Nanosecond), true},
		{pair.pair.Leaf.NotAfter, false},
	} {
		if err := checkValidity(&pair.pair, tc.now); (err == nil) != tc.valid {
			t.Errorf("validity at %s: got %v, want valid=%v", tc.now, err, tc.valid)
		}
	}
	loader := &Loader{}
	if err := loader.CheckCertificate(nil); err == nil {
		t.Fatal("empty certificate cache was ready")
	}
	expired := newTestPair(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	loader.current.Store(&expired.pair)
	if err := loader.CheckCertificate(nil); err == nil {
		t.Fatal("expired certificate cache was ready")
	}
}

func TestConfigureMetrics(t *testing.T) {
	for _, tc := range []struct {
		name     string
		options  metricsserver.Options
		generate bool
	}{
		{"disabled", metricsserver.Options{BindAddress: "0", SecureServing: true}, false},
		{"HTTP", metricsserver.Options{BindAddress: ":8080"}, false},
		{"self-signed", metricsserver.Options{BindAddress: ":8443", SecureServing: true, CertDir: t.TempDir()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loader, err := ConfigureMetrics(&tc.options, logr.Discard())
			if err != nil || loader != nil {
				t.Fatalf("want no file loader, got loader=%v error=%v", loader, err)
			}
			config := &tls.Config{}
			for _, option := range tc.options.TLSOpts {
				option(config)
			}
			if (config.GetCertificate != nil) != tc.generate {
				t.Fatal("unexpected certificate callback configuration")
			}
			if tc.generate {
				certificate, err := config.GetCertificate(nil)
				if err != nil || certificate == nil {
					t.Fatalf("missing generated certificate: %v", err)
				}
				if err := certificate.Leaf.VerifyHostname("localhost"); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, string)
		fail  bool
	}{
		{"mounted certificate", func(t *testing.T, dir string) { validTestPair(t).write(t, dir) }, false},
		{"invalid mounted certificate", func(t *testing.T, dir string) {
			pair := validTestPair(t)
			pair.cert = []byte("invalid")
			pair.write(t, dir)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			options := metricsserver.Options{BindAddress: ":8443", SecureServing: true, CertDir: dir}
			loader, err := ConfigureMetrics(&options, logr.Discard())
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected configure error: %v", err)
			}
			if !tc.fail && loader == nil {
				t.Fatal("mounted certificate requires polling")
			}
		})
	}
}
