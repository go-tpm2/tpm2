// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, the go-tpm2/tpm2 authors. All rights reserved.

package tpm2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/go-tpm2/common"
)

var errInjected = errors.New("injected failure")

// hdr builds a TPM response: tag, size, rc, body.
func hdr(tag uint16, body []byte, rc uint32) []byte {
	b := common.PutU16(nil, tag)
	b = common.PutU32(b, uint32(10+len(body)))
	b = common.PutU32(b, rc)
	return append(b, body...)
}

// swap replaces *p with v until the test ends.
func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// budgetReader yields n bytes, then fails.
type budgetReader struct{ n int }

func (r *budgetReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, errInjected
	}
	if len(p) > r.n {
		p = p[:r.n]
	}
	for i := range p {
		p[i] = byte(i + 1)
	}
	r.n -= len(p)
	return len(p), nil
}

// replayTransport answers each Send with the next queued response; past the
// queue it answers a bare success (what FlushContext needs). err, when set,
// fails every Send.
type replayTransport struct {
	rsps [][]byte
	err  error
	i    int
}

func (r *replayTransport) Send([]byte) ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	i := r.i
	r.i++
	if i < len(r.rsps) {
		return r.rsps[i], nil
	}
	return hdr(0x8001, nil, 0), nil
}

// truncated returns rsp with its body cut to k bytes and the header size fixed.
func truncated(rsp []byte, k int) []byte {
	tag, _ := common.GetU16(rsp, 0)
	return hdr(tag, rsp[10:10+k], 0)
}

// mutTransport runs the real TPM and alters the response of one command.
type mutTransport struct {
	inner      common.Transport
	cc         uint32
	nth        int  // 1-based occurrence of cc to alter
	from       bool // alter every occurrence from nth on
	mode       string
	k          int
	seen, hits int
	bodyLen    int
}

func (m *mutTransport) Send(cmd []byte) ([]byte, error) {
	rsp, err := m.inner.Send(cmd)
	if err != nil {
		return nil, err
	}
	cc, _ := common.GetU32(cmd, 6)
	if cc != m.cc {
		return rsp, nil
	}
	m.seen++
	if m.seen < m.nth || (m.seen > m.nth && !m.from) {
		return rsp, nil
	}
	m.hits++
	switch m.mode {
	case "probe":
		m.bodyLen = len(rsp) - 10
	case "err":
		return nil, errInjected
	case "rc":
		return hdr(0x8001, nil, 0x101), nil
	case "pcr":
		return hdr(0x8001, nil, rcPCRChanged), nil
	case "trunc":
		if m.k < len(rsp)-10 {
			return truncated(rsp, m.k), nil
		}
	}
	return rsp, nil
}

// countTransport counts the commands it forwards.
type countTransport struct {
	inner common.Transport
	n     int
}

func (c *countTransport) Send(cmd []byte) ([]byte, error) {
	c.n++
	return c.inner.Send(cmd)
}

// flushAllExcept flushes every transient object and session but keep.
func flushAllExcept(t *testing.T, tpm *TPM, keep ...uint32) {
	t.Helper()
	for _, base := range []uint32{0x80000000, 0x02000000, 0x03000000} {
		hs, err := tpm.GetHandles(base, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hs {
			if !slices.Contains(keep, h) {
				_ = tpm.FlushContext(h)
			}
		}
	}
}

// TestUnsealSaltedFaultInjection alters, one at a time, the response of every
// command UnsealSalted sends: it must fail cleanly (or still return the right
// secret), never panic and never leak a handle.
func TestUnsealSaltedFaultInjection(t *testing.T) {
	tpm, _ := startSwtpmRec(t)
	real := tpm.t
	primary, pub, err := tpm.CreateLegacyStoragePrimary(AlgECC)
	if err != nil {
		t.Fatal(err)
	}
	sel := []PCRSelection{{Hash: algSHA256, PCRs: []int{16}}}
	_, vals, err := tpm.PCRRead(sel)
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 17)
	priv, spub, policy, err := tpm.SealToPCR(primary, secret, sel, vals)
	if err != nil {
		t.Fatal(err)
	}
	mt := &mutTransport{inner: real}
	ft := New(mt)
	run := func(cc common.TPM_CC, nth int, from bool, mode string, k int) ([]byte, error) {
		*mt = mutTransport{inner: real, cc: uint32(cc), nth: nth, from: from, mode: mode, k: k}
		got, err := ft.UnsealSalted(primary, pub, priv, spub, sel, policy)
		flushAllExcept(t, tpm, primary) // an altered reply hides a handle from us
		return got, err
	}

	for _, step := range []struct {
		name string
		cc   common.TPM_CC
		nth  int
	}{
		{"load", common.CCLoad, 1},
		{"start enc session", ccStartAuthSession, 1},
		{"start policy session", ccStartAuthSession, 2},
		{"policy pcr", ccPolicyPCR, 1},
		{"policy digest", ccPolicyGetDigest, 1},
		{"unseal", ccUnseal, 1},
	} {
		got, err := run(step.cc, step.nth, false, "probe", 0)
		if err != nil || !bytes.Equal(got, secret) || mt.hits != 1 {
			t.Fatalf("%s probe: %v hits %d", step.name, err, mt.hits)
		}
		bodyLen := mt.bodyLen
		// The error of the failing step itself comes back, not a later
		// step's complaint about the state it left.
		if _, err := run(step.cc, step.nth, false, "err", 0); !errors.Is(err, errInjected) || mt.hits != 1 {
			t.Fatalf("%s/err: %v, hits %d", step.name, err, mt.hits)
		}
		var rcErr *TPMError
		if _, err := run(step.cc, step.nth, false, "rc", 0); !errors.As(err, &rcErr) || rcErr.RC != 0x101 || mt.hits != 1 {
			t.Fatalf("%s/rc: %v, hits %d", step.name, err, mt.hits)
		}
		for k := 0; k < bodyLen; k++ {
			got, err := run(step.cc, step.nth, false, "trunc", k)
			if err == nil && !bytes.Equal(got, secret) {
				t.Fatalf("%s trunc %d: wrong secret without error", step.name, k)
			}
		}
	}

	// A PCR extend that races the policy session restarts it, a bounded
	// number of times.
	got, err := run(ccPolicyPCR, 1, false, "pcr", 0)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("one PCR_CHANGED must be retried: %v", err)
	}
	_, err = run(ccPolicyPCR, 1, true, "pcr", 0)
	var te *TPMError
	if !errors.As(err, &te) || te.RC != rcPCRChanged {
		t.Fatalf("persistent PCR_CHANGED: %v", err)
	}
	if mt.hits != pcrChangedRetries+1 {
		t.Fatalf("attempts: %d, want %d", mt.hits, pcrChangedRetries+1)
	}

	// Not even a name can be computed from a garbage public area.
	// Nothing reaches the TPM.
	ct := &countTransport{inner: real}
	if _, err := New(ct).UnsealSalted(primary, pub, priv, []byte{1}, sel, policy); err == nil || ct.n != 0 {
		t.Fatalf("garbage public area: %v, %d commands sent", err, ct.n)
	}

	// Entropy failure while starting the sessions.
	swap[io.Reader](t, &randReader, &budgetReader{n: 32})
	if _, err := tpm.UnsealSalted(primary, pub, priv, spub, sel, policy); !errors.Is(err, errInjected) {
		t.Fatalf("policy nonce entropy: %v", err)
	}
	flushAllExcept(t, tpm, primary)
	for _, h := range []uint32{0x02000000, 0x03000000} {
		if hs, _ := tpm.GetHandles(h, 64); len(hs) != 0 {
			t.Fatalf("sessions leaked: %x", hs)
		}
	}
}

// TestUnsealSaltedEmptyPCRSet: a secret sealed with no PCR at all (systemd
// --tpm2-pcrs=) has the all-zero policy digest and no PolicyPCR in it; sending
// PolicyPCR for an empty selection would break the unseal.
func TestUnsealSaltedEmptyPCRSet(t *testing.T) {
	tpm, _ := startSwtpmRec(t)
	primary, pub, err := tpm.CreateLegacyStoragePrimary(AlgECC)
	if err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, sha256.Size)
	secret := []byte("sealed to nothing")
	priv, spub, err := tpm.Create(primary, secret, zero)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tpm.UnsealSalted(primary, pub, priv, spub, nil, zero)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("empty selection: %q, %v", got, err)
	}
	// A recorded policy that is not the zero digest is still refused.
	other := bytes.Repeat([]byte{1}, sha256.Size)
	if _, err := tpm.UnsealSalted(primary, pub, priv, spub, nil, other); !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("wrong digest: %v", err)
	}
}

// TestReadPublicAndPrimaryParsing replays recorded responses cut at every
// length: each must be refused, none may panic.
func TestReadPublicAndPrimaryParsing(t *testing.T) {
	tpm, rec := startSwtpmRec(t)
	primary, pub, err := tpm.CreateLegacyStoragePrimary(AlgECC)
	if err != nil {
		t.Fatal(err)
	}
	createRsp := append([]byte(nil), rec.last...)
	if _, _, _, err := tpm.ReadPublic(primary); err != nil {
		t.Fatal(err)
	}
	readRsp := append([]byte(nil), rec.last...)
	sess, err := tpm.StartSaltedSession(primary, pub)
	if err != nil {
		t.Fatal(err)
	}
	startRsp := append([]byte(nil), rec.last...)
	_ = tpm.FlushContext(sess.Handle)

	bad := New(&replayTransport{err: errInjected})
	if _, _, _, err := bad.ReadPublic(primary); !errors.Is(err, errInjected) {
		t.Fatalf("ReadPublic transport error: %v", err)
	}
	if _, _, err := bad.CreateLegacyStoragePrimary(AlgECC); !errors.Is(err, errInjected) {
		t.Fatalf("CreateLegacyStoragePrimary transport error: %v", err)
	}
	if _, err := bad.StartSaltedSession(primary, pub); !errors.Is(err, errInjected) {
		t.Fatalf("StartSaltedSession transport error: %v", err)
	}

	for k := 0; k < len(readRsp)-10; k++ {
		_, _, _, err := New(&replayTransport{rsps: [][]byte{truncated(readRsp, k)}}).ReadPublic(primary)
		if !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("ReadPublic cut at %d: %v", k, err)
		}
	}
	need := 8 + 2 + len(pub) // handle, parameterSize, TPM2B_PUBLIC
	for k := 0; k < need; k++ {
		_, _, err := New(&replayTransport{rsps: [][]byte{truncated(createRsp, k)}}).CreateLegacyStoragePrimary(AlgECC)
		if !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("CreateLegacyStoragePrimary cut at %d: %v", k, err)
		}
	}
	for k := 0; k < 4+2+sha256.Size; k++ {
		_, err := New(&replayTransport{rsps: [][]byte{truncated(startRsp, k)}}).StartSaltedSession(primary, pub)
		if !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("StartSaltedSession cut at %d: %v", k, err)
		}
	}
	if _, _, err := tpm.CreateLegacyStoragePrimary(0x0008); err == nil || !strings.Contains(err.Error(), "unsupported primary") {
		t.Fatalf("unsupported primary: %v", err)
	}
}

func eccPublicBytes(x, y []byte) []byte {
	b := marshalECCStoragePublic()[2:]
	b = b[:len(b)-4]
	b = append(b, common.MarshalTPM2B(x)...)
	return append(b, common.MarshalTPM2B(y)...)
}

func rsaPublicBytes(sym, scheme bool, bits uint16, exp uint32, mod []byte) []byte {
	var p []byte
	p = common.PutU16(p, AlgRSA)
	p = common.PutU16(p, algSHA256)
	p = common.PutU32(p, storageObjectAttributes)
	p = common.PutU16(p, 0)
	if sym {
		p = common.PutU16(p, algAES)
		p = common.PutU16(p, 128)
		p = common.PutU16(p, algCFB)
	} else {
		p = common.PutU16(p, algNull)
	}
	if scheme {
		p = common.PutU16(p, 0x0014)
		p = common.PutU16(p, algSHA256)
	} else {
		p = common.PutU16(p, algNull)
	}
	p = common.PutU16(p, bits)
	p = common.PutU32(p, exp)
	return append(p, common.MarshalTPM2B(mod)...)
}

func TestParseStorageKey(t *testing.T) {
	// Size bounds.
	for _, n := range []int{0, 3, maxPublicSize + 1} {
		if _, _, _, _, err := parseStorageKey(make([]byte, n)); !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("len %d: %v", n, err)
		}
	}
	for _, n := range []int{4, maxPublicSize} {
		in := make([]byte, n)
		in[1] = 0x08 // keyedhash: not a storage key
		_, _, _, _, err := parseStorageKey(in)
		if err == nil || errors.Is(err, common.ErrShortBuffer) || !strings.Contains(err.Error(), "unsupported key type") {
			t.Fatalf("len %d: %v", n, err)
		}
	}

	// ECC: exact point, including coordinates with a stripped leading zero.
	var key *ecdh.PrivateKey
	for {
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if raw := k.PublicKey().Bytes(); raw[1] == 0 && raw[33] == 0 {
			key = k
			break
		}
	}
	raw := key.PublicKey().Bytes()
	for _, strip := range []bool{false, true} {
		x, y := raw[1:33], raw[33:65]
		if strip {
			x, y = x[1:], y[1:]
		}
		isECC, got, _, gx, err := parseStorageKey(eccPublicBytes(x, y))
		if err != nil || !isECC || !bytes.Equal(got, raw) || !bytes.Equal(gx, x) {
			t.Fatalf("ECC strip=%v: %v", strip, err)
		}
	}
	good := eccPublicBytes(raw[1:33], raw[33:65])
	for k := 0; k < len(good); k++ {
		if _, _, _, _, err := parseStorageKey(good[:k]); err == nil {
			t.Fatalf("ECC cut at %d accepted", k)
		}
	}
	long := bytes.Repeat([]byte{1}, 33)
	for _, b := range [][]byte{eccPublicBytes(long, raw[33:65]), eccPublicBytes(raw[1:33], long)} {
		if _, _, _, _, err := parseStorageKey(b); err == nil || !strings.Contains(err.Error(), "curve") {
			t.Fatalf("33-byte coordinate: %v", err)
		}
	}

	// RSA.
	mod := bytes.Repeat([]byte{0xC3}, 256)
	for _, sym := range []bool{false, true} {
		for _, scheme := range []bool{false, true} {
			for _, exp := range []uint32{0, 3, 1<<31 - 1} {
				isECC, _, pk, _, err := parseStorageKey(rsaPublicBytes(sym, scheme, 2048, exp, mod))
				want := int(exp)
				if exp == 0 {
					want = 65537
				}
				if err != nil || isECC || pk.E != want || !bytes.Equal(pk.N.Bytes(), mod) {
					t.Fatalf("RSA sym=%v scheme=%v exp=%d: %v", sym, scheme, exp, err)
				}
			}
		}
	}
	full := rsaPublicBytes(true, true, 2048, 0, mod)
	for k := 0; k < len(full); k++ {
		// Truncation is reported as such, not as an implausible key.
		if _, _, _, _, err := parseStorageKey(full[:k]); !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("RSA cut at %d: %v", k, err)
		}
	}
	for _, tc := range []struct {
		name string
		bits uint16
		exp  uint32
		mod  []byte
	}{
		{"1023 bits", 1023, 0, make([]byte, 127)},
		{"4097 bits", 4097, 0, make([]byte, 512)},
		{"short modulus", 2048, 0, mod[:255]},
		{"long modulus", 2048, 0, append(mod, 1)},
		{"huge exponent", 2048, 1 << 31, mod},
	} {
		if _, _, _, _, err := parseStorageKey(rsaPublicBytes(false, false, tc.bits, tc.exp, tc.mod)); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	for _, tc := range []struct {
		bits uint16
		mod  []byte
	}{{1024, bytes.Repeat([]byte{0xC3}, 128)}, {4096, bytes.Repeat([]byte{0xC3}, 512)}} {
		if _, _, _, _, err := parseStorageKey(rsaPublicBytes(false, false, tc.bits, 0, tc.mod)); err != nil {
			t.Fatalf("%d bits rejected: %v", tc.bits, err)
		}
	}
}

func TestPadTo(t *testing.T) {
	if got := padTo([]byte{1, 2}, 4); !bytes.Equal(got, []byte{0, 0, 1, 2}) {
		t.Fatal(got)
	}
	if got := padTo([]byte{1, 2, 3, 4}, 4); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatal(got)
	}
	if got := padTo([]byte{1, 2, 3, 4, 5}, 4); !bytes.Equal(got, []byte{1, 2, 3, 4, 5}) {
		t.Fatal(got)
	}
}

// TestStartSaltedSessionFailures drives the failures nothing can provoke from
// a real TPM: bad key material and failing primitives.
func TestStartSaltedSessionFailures(t *testing.T) {
	nonce := bytes.Repeat([]byte{5}, 32)
	startRsp := hdr(0x8001, append(common.PutU32(nil, 0x02000001), common.MarshalTPM2B(nonce)...), 0)
	rsaPub := rsaPublicBytes(true, false, 2048, 0, bytes.Repeat([]byte{0xC3}, 256))
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	raw := k.PublicKey().Bytes()
	eccPub := eccPublicBytes(raw[1:33], raw[33:65])
	newTPM := func() *TPM { return New(&replayTransport{rsps: [][]byte{startRsp}}) }

	// Success on both key types.
	for _, pub := range [][]byte{rsaPub, eccPub} {
		s, err := newTPM().StartSaltedSession(0x80000000, pub)
		if err != nil || s.Handle != 0x02000001 || !bytes.Equal(s.nonceTPM, nonce) || len(s.key) != 32 {
			t.Fatalf("session: %v", err)
		}
	}
	// A point that is not on the curve.
	if _, err := newTPM().StartSaltedSession(0x80000000, eccPublicBytes(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))); err == nil || !strings.Contains(err.Error(), "bad primary public key") {
		t.Fatalf("off-curve point: %v", err)
	}
	if _, err := newTPM().StartSaltedSession(0x80000000, []byte{1}); err == nil {
		t.Fatal("garbage public accepted")
	}
	swap(t, &ecdhGenerate, func() (*ecdh.PrivateKey, error) { return nil, errInjected })
	if _, err := newTPM().StartSaltedSession(0x80000000, eccPub); !errors.Is(err, errInjected) {
		t.Fatalf("keygen: %v", err)
	}
	swap(t, &ecdhGenerate, func() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) })
	swap(t, &ecdhShared, func(*ecdh.PrivateKey, *ecdh.PublicKey) ([]byte, error) { return nil, errInjected })
	if _, err := newTPM().StartSaltedSession(0x80000000, eccPub); !errors.Is(err, errInjected) {
		t.Fatalf("ecdh: %v", err)
	}
	swap(t, &oaepEncrypt, func(*rsa.PublicKey, []byte) ([]byte, error) { return nil, errInjected })
	if _, err := newTPM().StartSaltedSession(0x80000000, rsaPub); !errors.Is(err, errInjected) {
		t.Fatalf("oaep: %v", err)
	}
	// Entropy: the RSA salt, then the nonce, in each branch.
	// No entropy: the salt fails first, and nothing is encrypted with it.
	oaepCalls := 0
	swap(t, &oaepEncrypt, func(pub *rsa.PublicKey, msg []byte) ([]byte, error) {
		oaepCalls++
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, []byte("SECRET\x00"))
	})
	swap[io.Reader](t, &randReader, &budgetReader{n: 0})
	if _, err := newTPM().StartSaltedSession(0x80000000, rsaPub); !errors.Is(err, errInjected) || oaepCalls != 0 {
		t.Fatalf("rsa salt entropy: %v, %d encryptions", err, oaepCalls)
	}
	swap[io.Reader](t, &randReader, &budgetReader{n: 32})
	if _, err := newTPM().StartSaltedSession(0x80000000, rsaPub); !errors.Is(err, errInjected) {
		t.Fatalf("rsa nonce entropy: %v", err)
	}
	swap[io.Reader](t, &randReader, &budgetReader{n: 0})
	if _, err := newTPM().StartSaltedSession(0x80000000, eccPub); !errors.Is(err, errInjected) {
		t.Fatalf("ecc nonce entropy: %v", err)
	}
}

// fakeUnseal plays the TPM side of a two-session TPM2_Unseal, with the HMAC
// session key known, so every branch of UnsealEncrypted can be reached.
type fakeUnseal struct {
	enc    *HMACSession
	secret []byte
	params []byte // raw response parameters, instead of TPM2B(encrypted secret)
	rattrs uint8
	flip   bool
	cut    int // cut the body to this length; -1 none
	psz    int // parameterSize field; -1 for the true size
	err    error
	rc     uint32
}

func newFakeUnseal(enc *HMACSession, secret []byte) *fakeUnseal {
	return &fakeUnseal{enc: enc, secret: secret, rattrs: sessionContinue | sessionEncrypt, cut: -1, psz: -1}
}

func (f *fakeUnseal) Send(cmd []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.rc != 0 {
		return hdr(0x8001, nil, f.rc), nil
	}
	r := cmd[18:] // header, item handle, authorizationSize
	r = r[4:]     // session 0 handle
	_, r, _ = common.UnmarshalTPM2B(r)
	r = r[1:]
	_, r, _ = common.UnmarshalTPM2B(r)
	newNonce, _, _ := common.UnmarshalTPM2B(r[4:])
	nt := bytes.Repeat([]byte{7}, 32)
	kiv := KDFa(f.enc.key, "CFB", nt, newNonce, 256)
	blk, _ := aes.NewCipher(kiv[:16])
	ct := make([]byte, len(f.secret))
	cipher.NewCFBEncrypter(blk, kiv[16:32]).XORKeyStream(ct, f.secret)
	params := common.MarshalTPM2B(ct)
	if f.params != nil {
		params = f.params
	}
	rph := sha256.New()
	rph.Write(common.PutU32(nil, 0))
	rph.Write(ccBytes(ccUnseal))
	rph.Write(params)
	m := hmac.New(sha256.New, f.enc.key)
	m.Write(rph.Sum(nil))
	m.Write(nt)
	m.Write(newNonce)
	m.Write([]byte{f.rattrs})
	sum := m.Sum(nil)
	if f.flip {
		params = append([]byte(nil), params...)
		params[len(params)-1] ^= 1
	}
	psz := len(params)
	if f.psz >= 0 {
		psz = f.psz
	}
	body := common.PutU32(nil, uint32(psz))
	body = append(body, params...)
	body = append(body, common.MarshalTPM2B(nil)...)
	body = common.PutU8(body, sessionContinue)
	body = append(body, common.MarshalTPM2B(nil)...)
	body = append(body, common.MarshalTPM2B(nt)...)
	body = common.PutU8(body, f.rattrs)
	body = append(body, common.MarshalTPM2B(sum)...)
	if f.cut >= 0 && f.cut < len(body) {
		body = body[:f.cut]
	}
	return hdr(0x8002, body, 0), nil
}

func TestUnsealEncryptedBranches(t *testing.T) {
	secret := []byte("a secret that is not a multiple of the AES block")
	name := bytes.Repeat([]byte{9}, 34)
	mkEnc := func() *HMACSession {
		return &HMACSession{
			Handle:      0x02000000,
			key:         bytes.Repeat([]byte{3}, 32),
			nonceCaller: bytes.Repeat([]byte{1}, 32),
			nonceTPM:    bytes.Repeat([]byte{2}, 32),
		}
	}
	unseal := func(f *fakeUnseal) ([]byte, error) {
		return New(f).UnsealEncrypted(0x80000001, name, 0x03000000, f.enc)
	}

	f := newFakeUnseal(mkEnc(), secret)
	got, err := unseal(f)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
	if !bytes.Equal(f.enc.nonceTPM, bytes.Repeat([]byte{7}, 32)) || bytes.Equal(f.enc.nonceCaller, bytes.Repeat([]byte{1}, 32)) {
		t.Fatal("session nonces not rolled")
	}

	f = newFakeUnseal(mkEnc(), secret)
	f.err = errInjected
	if _, err := unseal(f); !errors.Is(err, errInjected) {
		t.Fatalf("transport error: %v", err)
	}
	f = newFakeUnseal(mkEnc(), secret)
	f.rc = 0x99D
	var te *TPMError
	if _, err := unseal(f); !errors.As(err, &te) || te.RC != 0x99D {
		t.Fatalf("rc: %v", err)
	}

	f = newFakeUnseal(mkEnc(), secret)
	f.flip = true
	if _, err := unseal(f); !errors.Is(err, ErrBadResponseHMAC) {
		t.Fatalf("flipped parameter: %v", err)
	}
	f = newFakeUnseal(mkEnc(), secret)
	f.rattrs = sessionContinue
	if _, err := unseal(f); err == nil || !strings.Contains(err.Error(), "did not encrypt") {
		t.Fatalf("plain reply: %v", err)
	}
	f = newFakeUnseal(mkEnc(), secret)
	f.params = []byte{0x00} // not a TPM2B
	if _, err := unseal(f); !errors.Is(err, common.ErrShortBuffer) {
		t.Fatalf("malformed parameters: %v", err)
	}
	f = newFakeUnseal(mkEnc(), secret)
	f.psz = 1 << 20
	if _, err := unseal(f); !errors.Is(err, common.ErrShortBuffer) {
		t.Fatalf("oversized parameterSize: %v", err)
	}

	f = newFakeUnseal(mkEnc(), secret)
	full, err := f.Send(sampleUnsealCommand())
	if err != nil {
		t.Fatal(err)
	}
	for k := 0; k < len(full)-10; k++ {
		f = newFakeUnseal(mkEnc(), secret)
		f.cut = k
		if _, err := unseal(f); !errors.Is(err, common.ErrShortBuffer) {
			t.Fatalf("body cut at %d: %v", k, err)
		}
	}

	swap(t, &newAES, func([]byte) (cipher.Block, error) { return nil, errInjected })
	if _, err := unseal(newFakeUnseal(mkEnc(), secret)); !errors.Is(err, errInjected) {
		t.Fatalf("cipher: %v", err)
	}
	swap(t, &newAES, aes.NewCipher) // the entropy failure must be the only one in play
	swap[io.Reader](t, &randReader, &budgetReader{n: 0})
	if _, err := unseal(newFakeUnseal(mkEnc(), secret)); !errors.Is(err, errInjected) {
		t.Fatalf("entropy: %v", err)
	}
}

// sampleUnsealCommand is a well-formed command, for the fake to answer once
// so a body length can be measured.
func sampleUnsealCommand() []byte {
	a0 := marshalPolicyAuth(0x03000000)
	a1 := common.PutU32(nil, 0x02000000)
	a1 = append(a1, common.MarshalTPM2B(make([]byte, 32))...)
	a1 = common.PutU8(a1, sessionContinue|sessionEncrypt)
	a1 = append(a1, common.MarshalTPM2B(make([]byte, 32))...)
	body := common.PutU32(nil, 0x80000001)
	body = common.PutU32(body, uint32(len(a0)+len(a1)))
	body = append(body, a0...)
	body = append(body, a1...)
	return common.BuildCommand(uint16(common.TagSessions), uint32(ccUnseal), body)
}
