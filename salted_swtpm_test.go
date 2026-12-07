// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, the go-tpm2/tpm2 authors. All rights reserved.

package tpm2

import (
	"bytes"
	"errors"
	"testing"

	"github.com/go-tpm2/common"
)

// TestUnsealSaltedSwtpm seals a secret to a PCR under each legacy primary
// (ECC and RSA), unseals it through a salted, encrypted session, then extends
// the PCR and checks the policy mismatch is refused before any unseal.
func TestUnsealSaltedSwtpm(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  uint16
	}{{"ecc", AlgECC}, {"rsa", AlgRSA}} {
		t.Run(tc.name, func(t *testing.T) {
			tpm := startSwtpm(t)
			primary, pub, err := tpm.CreateLegacyStoragePrimary(tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			defer tpm.FlushContext(primary)

			sel := []PCRSelection{{Hash: algSHA256, PCRs: []int{16}}}
			_, vals, err := tpm.PCRRead(sel)
			if err != nil {
				t.Fatal(err)
			}
			secret := bytes.Repeat([]byte{0xA5, 0x5A, 0x01}, 21)
			priv, spub, policy, err := tpm.SealToPCR(primary, secret, sel, vals)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tpm.UnsealSalted(primary, pub, priv, spub, sel, policy)
			if err != nil {
				t.Fatalf("UnsealSalted: %v", err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatal("secret mismatch")
			}
			// Again: sessions are fresh each time and nothing leaked.
			if _, err = tpm.UnsealSalted(primary, pub, priv, spub, sel, policy); err != nil {
				t.Fatalf("second UnsealSalted: %v", err)
			}
			// The same template must reproduce the same primary.
			p2, pub2, err := tpm.CreateLegacyStoragePrimary(tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			defer tpm.FlushContext(p2)
			if !bytes.Equal(pub, pub2) {
				t.Fatal("legacy primary is not deterministic")
			}
			// ReadPublic agrees with CreatePrimary.
			rpub, name, _, err := tpm.ReadPublic(primary)
			if err != nil {
				t.Fatal(err)
			}
			wantName, _ := ObjectName(pub)
			if !bytes.Equal(rpub, pub) || !bytes.Equal(name, wantName) {
				t.Fatal("ReadPublic differs from CreatePrimary")
			}

			if err := tpm.PCRExtend(16, algSHA256, bytes.Repeat([]byte{1}, 32)); err != nil {
				t.Fatal(err)
			}
			_, err = tpm.UnsealSalted(primary, pub, priv, spub, sel, policy)
			if !errors.Is(err, ErrPolicyMismatch) {
				t.Fatalf("want ErrPolicyMismatch, got %v", err)
			}
		})
	}
}

// TestUnsealSaltedFlushes checks no transient object or session is left
// loaded after success and after a refusal.
func TestUnsealSaltedFlushes(t *testing.T) {
	tpm := startSwtpm(t)
	primary, pub, err := tpm.CreateLegacyStoragePrimary(AlgECC)
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.FlushContext(primary)
	sel := []PCRSelection{{Hash: algSHA256, PCRs: []int{16}}}
	_, vals, _ := tpm.PCRRead(sel)
	priv, spub, policy, err := tpm.SealToPCR(primary, []byte("secret"), sel, vals)
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		n := 0
		for _, base := range []uint32{0x80000000, 0x02000000} { // transient objects, loaded sessions
			_, data, err := tpm.GetCapability(1, base, 64)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) >= 4 {
				c, _ := common.GetU32(data, 0)
				n += int(c)
			}
		}
		return n
	}
	before := count()
	for i := 0; i < 3; i++ {
		if _, err := tpm.UnsealSalted(primary, pub, priv, spub, sel, policy); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tpm.UnsealSalted(primary, pub, priv, spub, sel, bytes.Repeat([]byte{9}, 32)); !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("want mismatch, got %v", err)
	}
	if after := count(); after != before {
		t.Fatalf("handles leaked: before %d after %d", before, after)
	}
}
