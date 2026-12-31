// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

//go:build linux && amd64

package certloader

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/go-logr/logr"
	"golang.org/x/sys/unix"
	"k8s.io/client-go/rest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

// TestInotifyExhaustion uses a subprocess because seccomp filters are permanent
// for the process. Only that child returns EMFILE from inotify_init[1]; no node
// sysctls or resource quotas are changed, and other package tests are unaffected.
func TestInotifyExhaustion(t *testing.T) {
	if os.Getenv("KUBEARMOR_TEST_INOTIFY_FAILURE") != "1" {
		command := exec.Command(os.Args[0], "-test.run=^TestInotifyExhaustion$", "-test.v")
		command.Env = append(os.Environ(), "KUBEARMOR_TEST_INOTIFY_FAILURE=1")
		output, err := command.CombinedOutput()
		t.Logf("isolated regression test:\n%s", output)
		if err != nil {
			t.Fatalf("inotify failure regression: %v", err)
		}
		return
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: unix.SYS_INOTIFY_INIT},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_INOTIFY_INIT1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EMFILE)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	if errno != 0 || result != 0 {
		t.Fatalf("install process-local seccomp filter: result=%d errno=%v", result, errno)
	}

	t.Run("webhook", testWebhookWithoutInotify)
	t.Run("mounted metrics certificate", testMetricsWithoutInotify)
	t.Run("self-signed metrics certificate", testSelfSignedMetricsWithoutInotify)
}

func freeAddress(t *testing.T) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, port := listener.Addr().String(), listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address, port
}

func startService(t *testing.T, start func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("service failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("service did not stop after cancellation")
		}
	})
}

func clientTrusting(t *testing.T, certificates ...*tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	for _, certificate := range certificates {
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: time.Second}
}

func servesCertificate(client *http.Client, url string, want *tls.Certificate) bool {
	response, err := client.Get(url)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return err == nil && response.StatusCode < 300 && response.TLS != nil &&
		bytes.Equal(response.TLS.PeerCertificates[0].Raw, want.Certificate[0])
}

func testWebhookWithoutInotify(t *testing.T) {
	dir := t.TempDir()
	first, second := validTestPair(t), validTestPair(t)
	switchSecret(t, dir, "v1", first)
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	broken := webhook.NewServer(webhook.Options{CertDir: dir, Host: "127.0.0.1"})
	if err := broken.Start(context.Background()); !errors.Is(err, unix.EMFILE) {
		t.Fatalf("expected default webhook to fail with inotify EMFILE, got %v", err)
	} else {
		t.Logf("default webhook reproduces incident: %v", err)
	}
	loader := newTestLoader(t, dir)
	address, port := freeAddress(t)
	server := webhook.NewServer(webhook.Options{
		Host: "127.0.0.1", Port: port,
		TLSOpts: []func(*tls.Config){func(config *tls.Config) {
			config.GetCertificate = loader.GetCertificate
		}},
	})
	server.Register("/probe", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := server.StartedChecker()(nil); err == nil {
		t.Fatal("webhook was ready before listening")
	}
	startService(t, loader.Start)
	startService(t, server.Start)
	client := clientTrusting(t, &first.pair, &second.pair)
	url := "https://" + address + "/probe"
	eventually(t, func() bool { return servesCertificate(client, url, &first.pair) })
	if err := server.StartedChecker()(nil); err != nil {
		t.Fatalf("serving webhook was not ready: %v", err)
	}
	switchSecret(t, dir, "v2", second)
	eventually(t, func() bool { return servesCertificate(client, url, &second.pair) })
	if err := os.Remove(filepath.Join(dir, "v2", "tls.key")); err != nil {
		t.Fatal(err)
	}
	if err := loader.reload(); err == nil {
		t.Fatal("expected missing key reload error")
	}
	if !servesCertificate(client, url, &second.pair) || loader.CheckCertificate(nil) != nil {
		t.Fatal("failed update interrupted service with a valid cached certificate")
	}
	t.Log("polling webhook serves verified HTTPS, rotates projected Secret, and retains valid cache after reload failure")
}

func testMetricsWithoutInotify(t *testing.T) {
	dir := t.TempDir()
	first, second := validTestPair(t), validTestPair(t)
	first.write(t, dir)
	address, _ := freeAddress(t)
	options := metricsserver.Options{BindAddress: address, SecureServing: true, CertDir: dir}
	broken, err := metricsserver.NewServer(options, &rest.Config{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Start(context.Background()); !errors.Is(err, unix.EMFILE) {
		t.Fatalf("expected default metrics to fail with inotify EMFILE, got %v", err)
	}
	loader, err := ConfigureMetrics(&options, logr.Discard())
	if err != nil || loader == nil {
		t.Fatalf("configure mounted metrics certificate: loader=%v error=%v", loader, err)
	}
	loader.interval = 10 * time.Millisecond
	server, err := metricsserver.NewServer(options, &rest.Config{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	startService(t, loader.Start)
	startService(t, server.Start)
	client := clientTrusting(t, &first.pair, &second.pair)
	url := "https://" + address + "/metrics"
	eventually(t, func() bool { return servesCertificate(client, url, &first.pair) })
	second.write(t, dir)
	eventually(t, func() bool { return servesCertificate(client, url, &second.pair) })
	t.Log("mounted metrics certificate starts and rotates with inotify unavailable")
}

func testSelfSignedMetricsWithoutInotify(t *testing.T) {
	dir := t.TempDir()
	address, _ := freeAddress(t)
	options := metricsserver.Options{BindAddress: address, SecureServing: true, CertDir: dir}
	loader, err := ConfigureMetrics(&options, logr.Discard())
	if err != nil || loader != nil {
		t.Fatalf("configure self-signed metrics certificate: loader=%v error=%v", loader, err)
	}
	config := &tls.Config{}
	for _, option := range options.TLSOpts {
		option(config)
	}
	certificate, err := config.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Files appearing after configuration must not re-enable filesystem watching.
	validTestPair(t).write(t, dir)
	server, err := metricsserver.NewServer(options, &rest.Config{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	startService(t, server.Start)
	client := clientTrusting(t, certificate)
	eventually(t, func() bool { return servesCertificate(client, fmt.Sprintf("https://%s/metrics", address), certificate) })
	t.Log("self-signed metrics certificate remains usable without inotify")
}
