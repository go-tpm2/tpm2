// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, the go-tpm2/tpm2 authors. All rights reserved.

package tpm2

// A software TPM (swtpm, TPM 2.0) in the MS-simulator TCP mode drives the NV
// counter commands end to end. The test is skipped when swtpm is not
// installed, unless TPM2_REQUIRE_SWTPM is set (CI sets it), when a missing
// swtpm is a failure: a skipped test is not a pass.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-tpm2/common"
)

// swtpmConn frames commands for swtpm's TCP command channel:
// [TPM_SEND_COMMAND u32 | locality u8 | len u32 | cmd], reply
// [len u32 | rsp | result u32].
type swtpmConn struct{ c net.Conn }

func (s swtpmConn) Send(cmd []byte) ([]byte, error) {
	hdr := make([]byte, 9, 9+len(cmd))
	binary.BigEndian.PutUint32(hdr, 8)
	binary.BigEndian.PutUint32(hdr[5:], uint32(len(cmd)))
	if _, err := s.c.Write(append(hdr, cmd...)); err != nil {
		return nil, err
	}
	var n [4]byte
	if _, err := io.ReadFull(s.c, n[:]); err != nil {
		return nil, err
	}
	rsp := make([]byte, binary.BigEndian.Uint32(n[:]))
	if _, err := io.ReadFull(s.c, rsp); err != nil {
		return nil, err
	}
	_, err := io.ReadFull(s.c, n[:]) // trailing result code
	return rsp, err
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func dialRetry(t *testing.T, port int) net.Conn {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			return c
		}
	}
	t.Fatalf("swtpm did not listen on %d", port)
	return nil
}

// startSwtpm launches a fresh swtpm and returns a TPM on its command channel.
func startSwtpm(t *testing.T) *TPM {
	t.Helper()
	tpm, _ := startSwtpmRec(t)
	return tpm
}

// recorder keeps the last response the TPM sent, for tests that read a field
// the command layer does not decode.
type recorder struct {
	inner common.Transport
	last  []byte
}

func (r *recorder) Send(cmd []byte) ([]byte, error) {
	rsp, err := r.inner.Send(cmd)
	r.last = append(r.last[:0], rsp...)
	return rsp, err
}

// startSwtpmRec is startSwtpm that also returns the recorder.
func startSwtpmRec(t *testing.T) (*TPM, *recorder) {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("TPM2_REQUIRE_SWTPM") != "" {
			t.Fatal("swtpm not installed and TPM2_REQUIRE_SWTPM is set")
		}
		t.Skip("swtpm not installed")
	}
	cmdPort, platPort := freePort(t), freePort(t)
	caps, _ := exec.Command(bin, "socket", "--tpm2", "--print-capabilities").Output()
	args := append([]string{"socket", "--tpm2", "--tpmstate", "dir=" + t.TempDir(),
		"--server", fmt.Sprintf("type=tcp,port=%d", cmdPort),
		"--ctrl", fmt.Sprintf("type=tcp,port=%d", platPort),
		"--flags", "startup-clear", "--log", "level=1"}, seccompArgs(string(caps))...)
	cmd := exec.Command(bin, args...)
	cmd.Stderr = os.Stderr // swtpm's own log lines, for a CI failure to explain itself
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	plat := dialRetry(t, platPort)
	t.Cleanup(func() { plat.Close() })
	for _, c := range []uint32{1, 11} { // TPM_SIGNAL_POWER_ON, TPM_SIGNAL_NV_ON
		var b, r [4]byte
		binary.BigEndian.PutUint32(b[:], c)
		if _, err := plat.Write(b[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(plat, r[:]); err != nil {
			t.Fatal(err)
		}
	}
	conn := dialRetry(t, cmdPort)
	t.Cleanup(func() { conn.Close() })
	rec := &recorder{inner: swtpmConn{conn}}
	tpm := New(rec)
	// startup-clear already started it; a second Startup is TPM_RC_INITIALIZE.
	_ = tpm.Startup(uint16(common.SUClear))
	return tpm, rec
}

// seccompArgs turns the seccomp filter off when this swtpm has one: it fails
// under qemu-user (the emulated CI arches), and a test TPM on loopback needs
// no syscall filter. Builds without seccomp (Homebrew) reject the flag.
func seccompArgs(caps string) []string {
	if strings.Contains(caps, "cmdarg-seccomp") {
		return []string{"--seccomp", "action=none"}
	}
	return nil
}

func TestSeccompArgs(t *testing.T) {
	if a := seccompArgs(`{ "features": [ "cmdarg-seccomp", "tpm-send-command-header" ] }`); len(a) != 2 || a[0] != "--seccomp" {
		t.Fatalf("with seccomp: %v", a)
	}
	if a := seccompArgs(`{ "features": [ "tpm-send-command-header" ] }`); a != nil {
		t.Fatalf("without seccomp: %v", a)
	}
}

func rcOf(err error) uint32 {
	var te *TPMError
	if errors.As(err, &te) {
		return te.RC
	}
	return 0
}

func TestSwtpmCounter(t *testing.T) {
	tpm := startSwtpm(t)
	const idx, legacy uint32 = 0x01500010, 0x01500012
	auth := []byte("index-secret")

	// A wrong owner password is refused (the owner auth of swtpm is empty).
	if _, err := tpm.NVDefineCounter([]byte("not the owner"), auth, idx); err == nil {
		t.Fatal("define accepted a wrong owner password")
	}
	name, err := tpm.NVDefineCounter(nil, auth, idx)
	if err != nil {
		t.Fatalf("NVDefineCounter: %v", err)
	}
	pub, name2, err := tpm.NVReadPublic(idx)
	if err != nil {
		t.Fatal(err)
	}
	if string(name) != string(name2) || len(name) != 34 || name[0] != 0 || name[1] != 0x0B {
		t.Fatalf("name %x vs %x", name, name2)
	}
	if pub.Attributes&^NVWritten != CounterAttributes || !IsCounterAttributes(pub.Attributes) || pub.DataSize != 8 || len(pub.AuthPolicy) != 0 {
		t.Fatalf("public area %+v", pub)
	}

	// Not yet written: reading is refused.
	if _, err := tpm.NVReadCounter(auth, idx); err == nil {
		t.Fatal("read of an unwritten counter")
	}
	// Wrong index password: refused, the counter does not move.
	if err := tpm.NVIncrementAuth(idx, []byte("wrong"), idx); err == nil {
		t.Fatal("increment with a wrong authValue")
	}
	// The owner is not the holder of the authValue.
	if err := tpm.NVIncrement(idx); err == nil {
		t.Fatal("owner incremented an AUTHWRITE-only counter")
	}
	if err := tpm.NVIncrementAuth(idx, auth, idx); err != nil {
		t.Fatalf("NVIncrementAuth: %v", err)
	}
	c0, err := tpm.NVReadCounter(auth, idx)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 3; i++ {
		if err := tpm.NVIncrementAuth(idx, auth, idx); err != nil {
			t.Fatal(err)
		}
		if c, err := tpm.NVReadCounter(auth, idx); err != nil || c != c0+i {
			t.Fatalf("after %d increments: %d (%v), want %d", i, c, err, c0+i)
		}
	}
	if pub, _, _ := tpm.NVReadPublic(idx); pub.Attributes&NVWritten == 0 {
		t.Fatal("WRITTEN not set after an increment")
	}
	// Part 3 clause 31.7: NV_Write on a counter is TPM_RC_ATTRIBUTES.
	if err := tpm.NVWrite(idx, make([]byte, 8), 0); err == nil {
		t.Fatal("NV_Write on a counter")
	}
	// NO_DA: many wrong authValues do not lock the counter (nor the TPM's
	// dictionary-attack counter, which swtpm sets low by default).
	for i := 0; i < 40; i++ {
		if err := tpm.NVIncrementAuth(idx, []byte("wrong"), idx); err == nil {
			t.Fatal("increment with a wrong authValue")
		}
	}
	if err := tpm.NVIncrementAuth(idx, auth, idx); err != nil {
		t.Fatalf("after 40 failures: %v", err)
	}
	c0++ // that increment moved it; the redefinition check below is a floor
	// Deleting and redefining the counter cannot lower it: the same Name
	// (same type, attributes, policy), a value above the bound recorded.
	if err := tpm.NVUndefineSpaceAuth([]byte("not the owner"), idx); err == nil {
		t.Fatal("undefine accepted a wrong owner password")
	}
	if err := tpm.NVUndefineSpaceAuth(nil, idx); err != nil {
		t.Fatal(err)
	}
	again, err := tpm.NVDefineCounter(nil, auth, idx)
	if err != nil || string(again) != string(name) {
		t.Fatalf("redefined name %x (%v), want %x", again, err, name)
	}
	if err := tpm.NVIncrementAuth(idx, auth, idx); err != nil {
		t.Fatal(err)
	}
	if c, err := tpm.NVReadCounter(auth, idx); err != nil || c <= c0+3 {
		t.Fatalf("redefined counter %d (%v), want above %d", c, err, c0+3)
	}

	// A v0.9.0 counter (no NO_DA) still works, and is recognized.
	err = tpm.NVDefineSpaceAuth(nil, auth, NVPublic{Index: legacy, NameAlg: algSHA256,
		Attributes: LegacyCounterAttributes, DataSize: CounterSize})
	if err != nil {
		t.Fatal(err)
	}
	if err := tpm.NVIncrementAuth(legacy, auth, legacy); err != nil {
		t.Fatal(err)
	}
	if lp, _, err := tpm.NVReadPublic(legacy); err != nil || !IsCounterAttributes(lp.Attributes) || lp.Attributes&NVNoDA != 0 {
		t.Fatalf("legacy public area %+v (%v)", lp, err)
	}
	// The control for the NO_DA loop above: without NO_DA the same failures
	// lock the index out (TPM_RC_LOCKOUT, 0x921), so that loop proves something.
	for i := 0; i < 40; i++ {
		_ = tpm.NVIncrementAuth(legacy, []byte("wrong"), legacy)
	}
	if err := tpm.NVIncrementAuth(legacy, auth, legacy); rcOf(err) != 0x921 {
		t.Fatalf("a counter without NO_DA after 40 failures: %v, want TPM_RC_LOCKOUT", err)
	}
}
