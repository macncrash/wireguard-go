/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Hybrid local entropy mixer extension: MIT License (macncrash/wireguard-go).
 */

package device

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
)

const (
	// EnvEntropySource configures an optional local supplementary entropy source
	// mixed with Go's crypto/rand via BLAKE2s-256. Supported targets:
	//   - character device (e.g. /dev/urandom.ai via Linux CUSE)
	//   - Unix domain socket (e.g. /run/urandom.ai/stream.sock from urandom-devd)
	//   - POSIX FIFO / named pipe (e.g. /tmp/urandom.ai from urandom-devd)
	//   - "none" / "off" to disable auto-probing /dev/urandom.ai
	EnvEntropySource = "WG_ENTROPY_SOURCE"

	// EnvEntropyStrict when set to "1" or "true" makes external entropy failures
	// fatal instead of failing open to crypto/rand.
	EnvEntropyStrict = "WG_ENTROPY_STRICT"

	defaultEntropyDevice = "/dev/urandom.ai"
	entropyReadTimeout   = 250 * time.Millisecond
	entropyMixDomain     = "wireguard-go-hybrid-entropy-v1"
)

type entropyConfig struct {
	mu      sync.RWMutex
	path    string
	strict  bool
	counter atomic.Uint64
	inited  bool
}

var globalEntropy entropyConfig

func initEntropyFromEnvLocked() {
	if globalEntropy.inited {
		return
	}
	globalEntropy.inited = true

	rawPath := strings.TrimSpace(os.Getenv(EnvEntropySource))
	switch strings.ToLower(rawPath) {
	case "none", "off", "false", "0":
		globalEntropy.path = ""
	case "":
		// Opportunistically use /dev/urandom.ai if present on the host.
		if _, err := os.Stat(defaultEntropyDevice); err == nil {
			globalEntropy.path = defaultEntropyDevice
		}
	default:
		globalEntropy.path = rawPath
	}

	strict := strings.ToLower(strings.TrimSpace(os.Getenv(EnvEntropyStrict)))
	globalEntropy.strict = strict == "1" || strict == "true" || strict == "yes"
}

// ConfigureEntropySource overrides the optional supplementary entropy source at
// runtime. Pass path="" to use Go's crypto/rand exclusively. When strict is
// true, any failure reading from path returns an error instead of failing open.
func ConfigureEntropySource(path string, strict bool) {
	globalEntropy.mu.Lock()
	defer globalEntropy.mu.Unlock()
	globalEntropy.inited = true
	globalEntropy.path = strings.TrimSpace(path)
	globalEntropy.strict = strict
}

// EntropyStatus returns a human-readable summary of the active entropy mixer.
func EntropyStatus() string {
	globalEntropy.mu.RLock()
	if !globalEntropy.inited {
		globalEntropy.mu.RUnlock()
		globalEntropy.mu.Lock()
		initEntropyFromEnvLocked()
		path := globalEntropy.path
		strict := globalEntropy.strict
		globalEntropy.mu.Unlock()
		return formatEntropyStatus(path, strict)
	}
	path := globalEntropy.path
	strict := globalEntropy.strict
	globalEntropy.mu.RUnlock()
	return formatEntropyStatus(path, strict)
}

func formatEntropyStatus(path string, strict bool) string {
	if path == "" {
		return "crypto/rand (OS CSPRNG)"
	}
	mode := "fail-open"
	if strict {
		mode = "strict"
	}
	return fmt.Sprintf("hybrid BLAKE2s-256(crypto/rand || %s, %s)", path, mode)
}

// cryptoRandRead fills dst with cryptographically strong randomness.
//
// It ALWAYS reads from Go's OS CSPRNG (crypto/rand) as the mandatory trust root.
// When a local supplementary entropy source is configured (or /dev/urandom.ai is
// present), 32 supplementary bytes are read with a bounded timeout, checked
// against stuck/constant output, and folded together with the OS bytes through
// BLAKE2s-256. Because BLAKE2s-256 is collision/preimage resistant, the mixed
// output is at least as unpredictable as crypto/rand alone.
func cryptoRandRead(dst []byte) error {
	if len(dst) == 0 {
		return nil
	}

	var osSeed [32]byte
	if _, err := rand.Read(osSeed[:]); err != nil {
		return err
	}
	defer setZero(osSeed[:])

	globalEntropy.mu.RLock()
	if !globalEntropy.inited {
		globalEntropy.mu.RUnlock()
		globalEntropy.mu.Lock()
		initEntropyFromEnvLocked()
		globalEntropy.mu.Unlock()
		globalEntropy.mu.RLock()
	}
	extPath := globalEntropy.path
	strict := globalEntropy.strict
	globalEntropy.mu.RUnlock()

	if extPath == "" {
		if len(dst) <= len(osSeed) {
			copy(dst, osSeed[:len(dst)])
			return nil
		}
		_, err := rand.Read(dst)
		return err
	}

	var extSeed [32]byte
	defer setZero(extSeed[:])
	extOK := false

	if err := readExternalEntropy(extPath, extSeed[:]); err != nil {
		if strict {
			return fmt.Errorf("wireguard-go entropy source %q: %w", extPath, err)
		}
	} else if isStuckBytes(extSeed[:]) {
		if strict {
			return fmt.Errorf("wireguard-go entropy source %q failed stuck-byte check", extPath)
		}
	} else {
		extOK = true
	}

	if !extOK {
		if len(dst) <= len(osSeed) {
			copy(dst, osSeed[:len(dst)])
			return nil
		}
		_, err := rand.Read(dst)
		return err
	}

	// Combine mandatory OS seed + supplementary physical seed via BLAKE2s-256.
	h, err := blake2s.New256(nil)
	if err != nil {
		return err
	}
	var ctrBuf [8]byte
	binary.BigEndian.PutUint64(ctrBuf[:], globalEntropy.counter.Add(1))
	h.Write([]byte(entropyMixDomain))
	h.Write(ctrBuf[:])
	h.Write(osSeed[:])
	h.Write(extSeed[:])

	var key [blake2s.Size]byte
	h.Sum(key[:0])
	defer setZero(key[:])

	// Expand key into dst via BLAKE2s-256(key || block_counter).
	var block [blake2s.Size]byte
	defer setZero(block[:])
	var blkCtr [4]byte
	for pos, blk := 0, uint32(0); pos < len(dst); blk++ {
		eh, err := blake2s.New256(key[:])
		if err != nil {
			return err
		}
		binary.BigEndian.PutUint32(blkCtr[:], blk)
		eh.Write(blkCtr[:])
		eh.Sum(block[:0])
		n := copy(dst[pos:], block[:])
		pos += n
	}
	return nil
}

// isStuckBytes returns true if every byte in b is identical (e.g. all-zero or
// constant stuck hardware output). For a 32-byte uniform draw, the false
// positive rate is 256^(-31) ≈ 2^(-248).
func isStuckBytes(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	first := b[0]
	for _, v := range b[1:] {
		if v != first {
			return false
		}
	}
	return true
}

// readExternalEntropy reads len(dst) bytes from a Unix domain socket, character
// device, FIFO, or file with a bounded deadline so a dead daemon can never hang
// WireGuard handshakes.
func readExternalEntropy(path string, dst []byte) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}

	// Unix domain socket (e.g. `urandom-devd serve --unix /run/urandom.ai/stream.sock`)
	if fi.Mode()&os.ModeSocket != 0 {
		conn, err := net.DialTimeout("unix", path, entropyReadTimeout)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(entropyReadTimeout))
		_, err = io.ReadFull(conn, dst)
		return err
	}

	// Character device (/dev/urandom.ai), FIFO (/tmp/urandom.ai), or regular file.
	// Run with a timeout guard in case a FIFO has no active writer.
	type readResult struct {
		buf []byte
		err error
	}
	ch := make(chan readResult, 1)
	want := len(dst)
	go func() {
		f, err := os.Open(path)
		if err != nil {
			ch <- readResult{err: err}
			return
		}
		defer f.Close()
		_ = f.SetReadDeadline(time.Now().Add(entropyReadTimeout))
		tmp := make([]byte, want)
		_, err = io.ReadFull(f, tmp)
		ch <- readResult{buf: tmp, err: err}
	}()

	timer := time.NewTimer(entropyReadTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			if len(res.buf) > 0 {
				setZero(res.buf)
			}
			return res.err
		}
		copy(dst, res.buf)
		setZero(res.buf)
		return nil
	case <-timer.C:
		return errors.New("timed out reading external entropy source")
	}
}
