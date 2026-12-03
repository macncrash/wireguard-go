/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetEntropyForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ConfigureEntropySource("", false)
	})
}

func TestHybridEntropyOSOnly(t *testing.T) {
	resetEntropyForTest(t)
	ConfigureEntropySource("", false)

	if !strings.Contains(EntropyStatus(), "crypto/rand") {
		t.Fatalf("unexpected status: %s", EntropyStatus())
	}

	var a, b [48]byte
	if err := cryptoRandRead(a[:]); err != nil {
		t.Fatalf("cryptoRandRead(a): %v", err)
	}
	if err := cryptoRandRead(b[:]); err != nil {
		t.Fatalf("cryptoRandRead(b): %v", err)
	}
	if bytes.Equal(a[:], b[:]) {
		t.Fatal("two OS-only reads produced identical output")
	}
	if isStuckBytes(a[:]) {
		t.Fatal("OS-only read produced constant bytes")
	}
}

func TestHybridEntropyFileSourceAndMultiBlock(t *testing.T) {
	resetEntropyForTest(t)
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "entropy.bin")

	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i*37 + 11)
	}
	if err := os.WriteFile(srcPath, seed, 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}

	ConfigureEntropySource(srcPath, true)
	if !strings.Contains(EntropyStatus(), "hybrid BLAKE2s-256") || !strings.Contains(EntropyStatus(), "strict") {
		t.Fatalf("unexpected status: %s", EntropyStatus())
	}

	var a, b [64]byte
	if err := cryptoRandRead(a[:]); err != nil {
		t.Fatalf("cryptoRandRead(a): %v", err)
	}
	if err := cryptoRandRead(b[:]); err != nil {
		t.Fatalf("cryptoRandRead(b): %v", err)
	}
	if bytes.Equal(a[:], b[:]) {
		t.Fatal("hybrid reads must diverge due to OS CSPRNG + counter")
	}
	if bytes.Equal(a[:], seed) {
		t.Fatal("hybrid output must not echo raw external bytes")
	}
}

func TestHybridEntropyStuckSourceStrictVsFailOpen(t *testing.T) {
	resetEntropyForTest(t)
	tmp := t.TempDir()
	stuckPath := filepath.Join(tmp, "stuck.bin")
	if err := os.WriteFile(stuckPath, bytes.Repeat([]byte{0xAA}, 64), 0o600); err != nil {
		t.Fatalf("write stuck: %v", err)
	}

	// Strict mode must reject stuck external source.
	ConfigureEntropySource(stuckPath, true)
	var out [32]byte
	if err := cryptoRandRead(out[:]); err == nil {
		t.Fatal("expected strict mode to reject stuck external entropy source")
	}

	// Fail-open mode must succeed by falling back to crypto/rand.
	ConfigureEntropySource(stuckPath, false)
	if err := cryptoRandRead(out[:]); err != nil {
		t.Fatalf("expected fail-open mode to survive stuck source: %v", err)
	}
	if isStuckBytes(out[:]) {
		t.Fatal("fail-open output must not be constant")
	}
}

func TestHybridEntropyMissingSourceStrictVsFailOpen(t *testing.T) {
	resetEntropyForTest(t)
	missing := filepath.Join(t.TempDir(), "does-not-exist")

	ConfigureEntropySource(missing, true)
	var out [32]byte
	if err := cryptoRandRead(out[:]); err == nil {
		t.Fatal("expected strict mode to fail when source is missing")
	}

	ConfigureEntropySource(missing, false)
	if err := cryptoRandRead(out[:]); err != nil {
		t.Fatalf("expected fail-open mode to succeed when source is missing: %v", err)
	}
}

func TestHybridEntropyUnixSocketAndNewPrivateKey(t *testing.T) {
	resetEntropyForTest(t)
	// Use /tmp so the Unix socket path stays well under macOS's 104-byte sun_path limit.
	tmpDir, err := os.MkdirTemp("/tmp", "wg-ent-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("AF_UNIX listen unavailable in this environment: %v", err)
	}
	defer ln.Close()

	// Mock urandom-devd Unix stream server.
	go func() {
		var seq byte = 1
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			for i := range buf {
				buf[i] = byte(i) ^ seq
			}
			seq++
			_, _ = conn.Write(buf)
			_ = conn.Close()
		}
	}()

	ConfigureEntropySource(sockPath, true)

	sk1, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey 1: %v", err)
	}
	sk2, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey 2: %v", err)
	}
	if sk1.IsZero() || sk2.IsZero() {
		t.Fatal("generated private key is zero")
	}
	if sk1.Equals(sk2) {
		t.Fatal("two generated private keys are identical")
	}
	// Verify RFC 7748 clamping invariants.
	if sk1[0]&7 != 0 || sk1[31]&128 != 0 || sk1[31]&64 == 0 {
		t.Fatalf("private key not properly clamped: first=%02x last=%02x", sk1[0], sk1[31])
	}
}
