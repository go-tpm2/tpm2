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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/go-tpm2/common"
)

// This file adds what a PCR-sealed secret needs to come back OUT of a TPM
// without crossing the bus in clear: a salted HMAC session whose parameter
// encryption protects the TPM2_Unseal response, the RSA and ECC "legacy"
// storage primaries that systemd-creds recreates, ReadPublic for persistent
// keys (the SRK), and a high-level UnsealSalted that checks the policy digest
// BEFORE asking the TPM to release anything.
//
// Bibliography: TCG "TPM 2.0 Part 1: Architecture", clauses "Session-based
// encryption", "HMAC computation", "Salted sessions" and "KDFa"/"KDFe";
// "Part 3: Commands", TPM2_StartAuthSession, TPM2_ReadPublic, TPM2_Unseal.

const (
	ccReadPublic common.TPM_CC = 0x00000173

	// seHMAC is TPM_SE_HMAC.
	seHMAC uint8 = 0x00

	// TPMA_SESSION bits (TCG "Part 2", "TPMA_SESSION").
	sessionDecrypt uint8 = 0x20
	sessionEncrypt uint8 = 0x40

	// rcPCRChanged is TPM_RC_PCR_CHANGED (RC_VER1 + 0x028): a PCR changed
	// between PolicyPCR and the command that used the policy.
	rcPCRChanged uint32 = 0x128

	// pcrChangedRetries bounds the restart of a policy session that raced a
	// PCR extend.
	pcrChangedRetries = 5

	// maxPublicSize bounds a TPMT_PUBLIC this package will parse: the largest
	// legitimate one (RSA-4096 with all fields) is far below it.
	maxPublicSize = 2048
)

// Seams for tests: the entropy source and the two primitives whose failure
// cannot be provoked with valid inputs. Production values never change.
var (
	randReader   io.Reader = rand.Reader
	ecdhShared             = func(k *ecdh.PrivateKey, p *ecdh.PublicKey) ([]byte, error) { return k.ECDH(p) }
	ecdhGenerate           = func() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }
	oaepEncrypt            = func(pub *rsa.PublicKey, msg []byte) ([]byte, error) {
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, []byte("SECRET\x00"))
	}
	newAES = aes.NewCipher
)

// cursor reads big-endian TPM structures with a sticky error: the first read
// past the end poisons it, so one check after a whole sequence covers every
// step and no step needs a guard of its own. Sizes are uint32 so a length
// field cannot overflow int on a 32-bit platform.
type cursor struct {
	b   []byte
	err error
}

func (c *cursor) take(n uint32) []byte {
	if uint64(n) > uint64(len(c.b)) {
		c.err = common.ErrShortBuffer
		c.b = nil
		return nil
	}
	r := c.b[:n:n]
	c.b = c.b[n:]
	return r
}

// The fixed-width readers copy into a zeroed array, so a short read yields 0
// without a branch; the error is in c.err.
func (c *cursor) u8() uint8 {
	var v [1]byte
	copy(v[:], c.take(1))
	return v[0]
}

func (c *cursor) u16() uint16 {
	var v [2]byte
	copy(v[:], c.take(2))
	return binary.BigEndian.Uint16(v[:])
}

func (c *cursor) u32() uint32 {
	var v [4]byte
	copy(v[:], c.take(4))
	return binary.BigEndian.Uint32(v[:])
}

// tpm2b reads a TPM2B (u16 size, body).
func (c *cursor) tpm2b() []byte { return c.take(uint32(c.u16())) }

// randBytes returns n bytes from randReader.
func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(randReader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ErrPolicyMismatch is returned by UnsealSalted when the policy digest a
// policy session reaches for the requested PCRs differs from the digest the
// object was sealed to, i.e. the PCR state changed since sealing. It is
// detected BEFORE TPM2_Unseal is sent.
var ErrPolicyMismatch = errors.New("tpm2: PCR state changed since sealing (policy digest mismatch); re-seal")

// ErrBadResponseHMAC is returned when a response's HMAC does not verify.
var ErrBadResponseHMAC = errors.New("tpm2: response HMAC does not verify")

// ReadPublic runs TPM2_ReadPublic on a loaded or persistent object. It
// returns the TPMT_PUBLIC bytes (the contents of the TPM2B_PUBLIC), the Name
// and the qualified name. TCG "Part 3", "TPM2_ReadPublic".
func (tpm *TPM) ReadPublic(handle uint32) (public, name, qualifiedName []byte, err error) {
	rp, err := tpm.execute(common.TagNoSessions, ccReadPublic, common.PutU32(nil, handle))
	if err != nil {
		return nil, nil, nil, err
	}
	c := cursor{b: rp}
	pub, nm, qn := c.tpm2b(), c.tpm2b(), c.tpm2b()
	if c.err != nil {
		return nil, nil, nil, c.err
	}
	return append([]byte(nil), pub...), append([]byte(nil), nm...), append([]byte(nil), qn...), nil
}

// marshalRSAStoragePublic renders the TPM2B_PUBLIC of the RSA-2048
// restricted-decrypt storage parent with the same attributes and AES-128-CFB
// symmetric as the ECC one. This is systemd's legacy RSA template
// (tpm2_get_legacy_template): it must be reproduced exactly, as the primary
// key derives from the template.
func marshalRSAStoragePublic() []byte {
	var p []byte
	p = common.PutU16(p, AlgRSA)                  // type
	p = common.PutU16(p, algSHA256)               // nameAlg
	p = common.PutU32(p, storageObjectAttributes) // objectAttributes
	p = common.PutU16(p, 0)                       // authPolicy: empty
	p = common.PutU16(p, algAES)                  // symmetric.algorithm
	p = common.PutU16(p, 128)                     // symmetric.keyBits
	p = common.PutU16(p, algCFB)                  // symmetric.mode
	p = common.PutU16(p, algNull)                 // scheme
	p = common.PutU16(p, 2048)                    // keyBits
	p = common.PutU32(p, 0)                       // exponent: default
	p = common.PutU16(p, 0)                       // unique: empty modulus
	return common.MarshalTPM2B(p)
}

// CreateLegacyStoragePrimary runs TPM2_CreatePrimary in the owner hierarchy
// with systemd's "legacy" storage template for alg (AlgECC: P-256, AlgRSA:
// RSA-2048). Primary keys derive from the hierarchy seed and the template, so
// the same template yields the same key as the one that sealed the data. It
// returns the transient handle (the caller flushes it) and the TPMT_PUBLIC.
func (tpm *TPM) CreateLegacyStoragePrimary(alg uint16) (handle uint32, public []byte, err error) {
	var tmpl []byte
	switch alg {
	case AlgECC:
		tmpl = marshalECCStoragePublic()
	case AlgRSA:
		tmpl = marshalRSAStoragePublic()
	default:
		return 0, nil, fmt.Errorf("tpm2: unsupported primary algorithm 0x%04x", alg)
	}
	body := common.PutU32(nil, uint32(common.RHOwner))
	auth := marshalPasswordAuth()
	body = common.PutU32(body, uint32(len(auth)))
	body = append(body, auth...)
	body = append(body, marshalEmptySensitiveCreate()...)
	body = append(body, tmpl...)
	body = common.PutU16(body, 0)
	body = common.PutU32(body, 0)
	rp, err := tpm.execute(common.TagSessions, common.CCCreatePrimary, body)
	if err != nil {
		return 0, nil, err
	}
	c := cursor{b: rp}
	h := c.u32()
	c.u32() // parameterSize
	pub := c.tpm2b()
	if c.err != nil {
		_ = tpm.FlushContext(h) // h is 0 when the reply was too short to hold it
		return 0, nil, c.err
	}
	return h, append([]byte(nil), pub...), nil
}

// HMACSession is a salted HMAC session (empty authValue) used to encrypt the
// response of one command. It is single-goroutine state.
type HMACSession struct {
	// Handle is the session handle.
	Handle      uint32
	key         []byte
	nonceCaller []byte
	nonceTPM    []byte
}

// parseStorageKey extracts the public key of a storage primary's TPMT_PUBLIC.
func parseStorageKey(public []byte) (isECC bool, ecdhPub []byte, rsaPub *rsa.PublicKey, x []byte, err error) {
	if len(public) < 4 || len(public) > maxPublicSize {
		return false, nil, nil, nil, common.ErrShortBuffer
	}
	typ, _ := common.GetU16(public, 0)
	switch typ {
	case AlgECC:
		pt, err := parseTPMTPublicECCPoint(public)
		if err != nil {
			return false, nil, nil, nil, err
		}
		// Only P-256 is supported: the ephemeral key is generated on it.
		if len(pt.X) > 32 || len(pt.Y) > 32 {
			return false, nil, nil, nil, errors.New("tpm2: unsupported ECC curve for salted session")
		}
		raw := make([]byte, 65)
		raw[0] = 4
		copy(raw[1+32-len(pt.X):33], pt.X)
		copy(raw[33+32-len(pt.Y):65], pt.Y)
		return true, raw, nil, pt.X, nil
	case AlgRSA:
		pk, err := parseRSAPublic(public)
		if err != nil {
			return false, nil, nil, nil, err
		}
		return false, nil, pk, nil, nil
	}
	return false, nil, nil, nil, fmt.Errorf("tpm2: unsupported key type 0x%04x for salted session", typ)
}

// parseRSAPublic walks a TPMT_PUBLIC of an RSA key to modulus and exponent.
func parseRSAPublic(b []byte) (*rsa.PublicKey, error) {
	c := cursor{b: b}
	c.take(4 + 4) // type, nameAlg, objectAttributes
	c.tpm2b()     // authPolicy
	if sym := c.u16(); sym != algNull {
		c.take(4) // keyBits, mode
	}
	if scheme := c.u16(); scheme != algNull {
		c.take(2) // hash
	}
	bits := c.u16()
	exp := c.u32()
	mod := c.tpm2b()
	if c.err != nil {
		return nil, c.err
	}
	if exp == 0 {
		exp = 65537
	}
	if bits < 1024 || bits > 4096 || len(mod) != int(bits)/8 {
		return nil, errors.New("tpm2: implausible RSA public key")
	}
	if exp > 1<<31-1 {
		return nil, errors.New("tpm2: implausible RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: int(exp)}, nil
}

// StartSaltedSession runs TPM2_StartAuthSession for an HMAC session salted to
// the storage key primary (whose TPMT_PUBLIC is primaryPublic), with AES-128
// CFB parameter encryption and an empty bind. The salt is encrypted to the
// key as TCG "Part 1" (Secret Sharing) prescribes: OAEP (label "SECRET") for
// RSA, ECDH + KDFe for ECC. The caller flushes the session.
func (tpm *TPM) StartSaltedSession(primary uint32, primaryPublic []byte) (*HMACSession, error) {
	isECC, ecRaw, rsaPub, pubX, err := parseStorageKey(primaryPublic)
	if err != nil {
		return nil, err
	}
	var salt, encSalt []byte
	if isECC {
		curve := ecdh.P256()
		peer, err := curve.NewPublicKey(ecRaw)
		if err != nil {
			return nil, fmt.Errorf("tpm2: bad primary public key: %w", err)
		}
		eph, err := ecdhGenerate()
		if err != nil {
			return nil, err
		}
		z, err := ecdhShared(eph, peer)
		if err != nil {
			return nil, err
		}
		ep := eph.PublicKey().Bytes() // 04 || X || Y
		ex, ey := ep[1:33], ep[33:65]
		salt = KDFe(z, "SECRET", ex, padTo(pubX, 32), 256)
		pt := common.MarshalTPM2B(ex)
		pt = append(pt, common.MarshalTPM2B(ey)...)
		encSalt = common.MarshalTPM2B(pt)
	} else {
		salt, err = randBytes(sha256.Size)
		if err != nil {
			return nil, err
		}
		ct, err := oaepEncrypt(rsaPub, salt)
		if err != nil {
			return nil, err
		}
		encSalt = common.MarshalTPM2B(ct)
	}

	nonceCaller, err := randBytes(sha256.Size)
	if err != nil {
		return nil, err
	}
	body := common.PutU32(nil, primary) // tpmKey
	body = common.PutU32(body, rhNull)  // bind
	body = append(body, common.MarshalTPM2B(nonceCaller)...)
	body = append(body, encSalt...)
	body = common.PutU8(body, seHMAC)
	body = common.PutU16(body, algAES)
	body = common.PutU16(body, 128)
	body = common.PutU16(body, algCFB)
	body = common.PutU16(body, algSHA256)
	rp, err := tpm.execute(common.TagNoSessions, ccStartAuthSession, body)
	if err != nil {
		return nil, err
	}
	h, ok := common.GetU32(rp, 0)
	if !ok {
		return nil, common.ErrShortBuffer
	}
	nt, _, err := common.UnmarshalTPM2B(rp[4:])
	if err != nil {
		_ = tpm.FlushContext(h)
		return nil, err
	}
	nt = append([]byte(nil), nt...)
	return &HMACSession{
		Handle:      h,
		key:         KDFa(salt, "ATH", nt, nonceCaller, 256),
		nonceCaller: nonceCaller,
		nonceTPM:    nt,
	}, nil
}

func padTo(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// UnsealEncrypted runs TPM2_Unseal on item (whose Name is itemName) with two
// sessions: policy (already driven to the object's policy) authorises, and
// enc (a salted HMAC session) encrypts the response. The response HMAC is
// verified and the secret decrypted. Both sessions stay alive on return
// (continueSession); callers flush them on every path, success or failure.
func (tpm *TPM) UnsealEncrypted(item uint32, itemName []byte, policy uint32, enc *HMACSession) ([]byte, error) {
	newNonce, err := randBytes(sha256.Size)
	if err != nil {
		return nil, err
	}
	attrs := sessionContinue | sessionEncrypt

	cp := sha256.New()
	cp.Write(ccBytes(ccUnseal))
	cp.Write(itemName)
	cpHash := cp.Sum(nil)

	m := hmac.New(sha256.New, enc.key)
	m.Write(cpHash)
	m.Write(newNonce)
	m.Write(enc.nonceTPM)
	m.Write([]byte{attrs})

	a0 := marshalPolicyAuth(policy)
	a1 := common.PutU32(nil, enc.Handle)
	a1 = append(a1, common.MarshalTPM2B(newNonce)...)
	a1 = common.PutU8(a1, attrs)
	a1 = append(a1, common.MarshalTPM2B(m.Sum(nil))...)

	body := common.PutU32(nil, item)
	body = common.PutU32(body, uint32(len(a0)+len(a1)))
	body = append(body, a0...)
	body = append(body, a1...)

	rp, err := tpm.execute(common.TagSessions, ccUnseal, body)
	if err != nil {
		return nil, err
	}
	c := cursor{b: rp}
	params := c.take(c.u32())
	// Session 0 (policy): nonce, attributes, hmac.
	c.tpm2b()
	c.u8()
	c.tpm2b()
	// Session 1 (encryption).
	nonceTPM := c.tpm2b()
	rattrs := c.u8()
	gotHMAC := c.tpm2b()
	if c.err != nil {
		return nil, c.err
	}
	rph := sha256.New()
	rph.Write(common.PutU32(nil, 0)) // response code: success
	rph.Write(ccBytes(ccUnseal))
	rph.Write(params)
	rm := hmac.New(sha256.New, enc.key)
	rm.Write(rph.Sum(nil))
	rm.Write(nonceTPM)
	rm.Write(newNonce)
	rm.Write([]byte{rattrs})
	if !hmac.Equal(rm.Sum(nil), gotHMAC) {
		return nil, ErrBadResponseHMAC
	}
	enc.nonceTPM = append([]byte(nil), nonceTPM...)
	enc.nonceCaller = newNonce
	if rattrs&sessionEncrypt == 0 {
		return nil, errors.New("tpm2: TPM did not encrypt the unsealed secret")
	}

	d, _, err := common.UnmarshalTPM2B(params)
	if err != nil {
		return nil, err
	}
	kiv := KDFa(enc.key, "CFB", nonceTPM, newNonce, 256)
	blk, err := newAES(kiv[:16])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(d))
	cipher.NewCFBDecrypter(blk, kiv[16:32]).XORKeyStream(out, d)
	return out, nil
}

// UnsealSalted is the full unseal flow for a secret sealed to a PCR policy:
// Load under primary (the primary's TPMT_PUBLIC is primaryPublic), run a
// policy session through PolicyPCR(sel), compare the reached digest to
// wantPolicy (ErrPolicyMismatch when they differ, before anything is
// released), then TPM2_Unseal over a salted, encrypted session. Every
// transient handle created here is flushed on every path; primary is left to
// the caller. A PCR_CHANGED race restarts the policy session a bounded number
// of times.
func (tpm *TPM) UnsealSalted(primary uint32, primaryPublic, priv, pub []byte, sel []PCRSelection, wantPolicy []byte) (secret []byte, err error) {
	name, err := ObjectName(pub)
	if err != nil {
		return nil, err
	}
	item, err := tpm.Load(primary, priv, pub)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tpm.FlushContext(item) }()

	for attempt := 0; ; attempt++ {
		secret, err = tpm.unsealOnce(primary, primaryPublic, item, name, sel, wantPolicy)
		var te *TPMError
		if errors.As(err, &te) && te.RC == rcPCRChanged && attempt < pcrChangedRetries {
			continue
		}
		return secret, err
	}
}

// unsealOnce runs one attempt with a fresh encryption and policy session, so
// a retry never reuses session nonces the TPM may have rolled.
func (tpm *TPM) unsealOnce(primary uint32, primaryPublic []byte, item uint32, name []byte, sel []PCRSelection, wantPolicy []byte) ([]byte, error) {
	enc, err := tpm.StartSaltedSession(primary, primaryPublic)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tpm.FlushContext(enc.Handle) }()
	nc, err := randBytes(sha256.Size)
	if err != nil {
		return nil, err
	}
	ps, _, err := tpm.StartAuthSession(nc)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tpm.FlushContext(ps) }()
	// systemd seals with no PolicyPCR at all when the PCR mask is empty
	// (tpm2_policy_pcr skips a zero mask), so the policy digest stays zero.
	if len(sel) > 0 {
		if err := tpm.PolicyPCR(ps, sel); err != nil {
			return nil, err
		}
	}
	got, err := tpm.PolicyGetDigest(ps)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, wantPolicy) {
		return nil, ErrPolicyMismatch
	}
	return tpm.UnsealEncrypted(item, name, ps, enc)
}
