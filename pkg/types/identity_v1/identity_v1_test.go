// Copyright 2026 The Sigstore Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package identity_v1

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"

	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/fulcio/pkg/server"
	"github.com/sigstore/rekor-tiles/v2/internal/algorithmregistry"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/merkle/rfc6962"
)

func generateTestPayload(receiptType byte, rawPubKey []byte) (msgHash [sha256.Size]byte, contextHash [sha256.Size]byte, payload []byte) {
	msgHash = sha256.Sum256([]byte("test message"))
	contextHash = sha256.Sum256([]byte("val1"))
	leafOwnerHash := sha256.Sum256(rawPubKey)

	payload = []byte(SpecDomainSeparator)
	payload = append(payload, 0x00, LeafVersion, receiptType)
	payload = append(payload, leafOwnerHash[:]...)

	msgDoubleHash := sha256.Sum256(msgHash[:])
	payload = append(payload, msgDoubleHash[:]...)

	k1 := sha256.Sum256([]byte(ContextKeyName))
	kDoubleHash := sha256.Sum256(k1[:])
	vDoubleHash := sha256.Sum256(contextHash[:])
	payload = append(payload, kDoubleHash[:]...)
	payload = append(payload, vDoubleHash[:]...)
	return msgHash, contextHash, payload
}

func generateValidRequest(t *testing.T) *pb.IdentityRequestV001 {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rawPub := []byte(pub)
	msgHash, vHash, payload := generateTestPayload(ReceiptTypeEd25519, rawPub)
	sig := ed25519.Sign(priv, payload)

	return &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{
			PublicKey: &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ED25519,
				PublicKey: rawPub,
				Signature: sig,
				Context:   vHash[:],
			},
		},
		Message: msgHash[:],
	}
}

func generateValidMLDSARequest(t *testing.T) *pb.IdentityRequestV001 {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	rawPub := priv.PublicKey().Bytes()
	msgHash, vHash, payload := generateTestPayload(ReceiptTypeMLDSA44, rawPub)
	sig, err := priv.Sign(nil, payload, nil)
	require.NoError(t, err)

	return &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{
			PublicKey: &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ML_DSA_44,
				PublicKey: rawPub,
				Signature: sig,
				Context:   vHash[:],
			},
		},
		Message: msgHash[:],
	}
}

func TestToLogEntry(t *testing.T) {
	req := generateValidRequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	leafBytes, extraData, err := ToLogEntry(context.Background(), req, algReg, nil)
	require.NoError(t, err)
	require.Len(t, leafBytes, 2+5*sha256.Size)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, ReceiptTypeEd25519, leafBytes[1])
	assert.Equal(t, fmt.Appendf(nil, "%s:%s", ContextKeyName, hex.EncodeToString(req.GetPublicKey().GetContext())), extraData)

	leafOwnerHash := sha256.Sum256(req.GetPublicKey().GetPublicKey())
	assert.Equal(t, leafOwnerHash[:], leafBytes[2:34]) // H(raw Ed25519 pubkey)

	msgHash := sha256.Sum256(req.GetMessage())
	assert.Equal(t, msgHash[:], leafBytes[34:66]) // H(H(data))

	k1 := sha256.Sum256([]byte(ContextKeyName))
	kDoubleHash := sha256.Sum256(k1[:])
	assert.Equal(t, kDoubleHash[:], leafBytes[66:98]) // H(H("context"))

	vDoubleHash := sha256.Sum256(req.GetPublicKey().GetContext())
	assert.Equal(t, vDoubleHash[:], leafBytes[98:130]) // H(H(contextVal))

	sigHash := sha256.Sum256(req.GetPublicKey().GetSignature())
	assert.Equal(t, sigHash[:], leafBytes[130:162]) // H(signature)
}

func TestToLogEntry_NoContext(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rawPub := []byte(pub)
	leafOwnerHash := sha256.Sum256(rawPub)
	msgHash := sha256.Sum256([]byte("test message"))
	msgDoubleHash := sha256.Sum256(msgHash[:])

	payload := append([]byte(SpecDomainSeparator), 0x00, LeafVersion, ReceiptTypeEd25519)
	payload = append(payload, leafOwnerHash[:]...)
	payload = append(payload, msgDoubleHash[:]...)
	sig := ed25519.Sign(priv, payload)

	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{
			PublicKey: &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ED25519,
				PublicKey: rawPub,
				Signature: sig,
			},
		},
		Message: msgHash[:],
	}

	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	leafBytes, extraData, err := ToLogEntry(context.Background(), req, algReg, nil)
	require.NoError(t, err)
	assert.Nil(t, extraData)
	require.Len(t, leafBytes, 2+3*sha256.Size)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, ReceiptTypeEd25519, leafBytes[1])
	assert.Equal(t, leafOwnerHash[:], leafBytes[2:34])
	assert.Equal(t, msgDoubleHash[:], leafBytes[34:66])

	sigHash := sha256.Sum256(sig)
	assert.Equal(t, sigHash[:], leafBytes[66:98])
}

func TestToLogEntry_NilAlgorithmRegistry(t *testing.T) {
	req := generateValidRequest(t)

	leafBytes, _, err := ToLogEntry(context.Background(), req, nil, nil)
	assert.ErrorContains(t, err, "algorithm registry must be provided")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidSignature(t *testing.T) {
	req := generateValidRequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	// Invalidate the signature by flipping the last byte (in S, keeping R canonical)
	req.GetPublicKey().Signature[len(req.GetPublicKey().Signature)-1] ^= 0xFF

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidEd25519Point(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	msgHash := sha256.Sum256([]byte("test message"))

	// Identity point (0, 1) encoded in RFC 8032 little-endian form: [0x01, 0x00, ..., 0x00].
	// With A = (0, 1) and sig = R(0, 1) || S(0), standard ed25519.Verify accepts any message.
	identityPoint := make([]byte, ed25519.PublicKeySize)
	identityPoint[0] = 0x01
	forgedSig := make([]byte, ed25519.SignatureSize)
	forgedSig[0] = 0x01

	// Non-canonical encoding of (0, 1) with y = 1 + p = 2^255 - 18.
	nonCanonicalY := bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize)
	nonCanonicalY[0] = 0xee
	nonCanonicalY[31] = 0x7f

	// Non-canonical encoding of (0, 1) with x = 0 and sign bit set.
	nonCanonicalSign := make([]byte, ed25519.PublicKeySize)
	nonCanonicalSign[0] = 0x01
	nonCanonicalSign[31] = 0x80

	// Valid prime-order key with a small-order R point in the signature.
	validPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name        string
		pubKey      []byte
		sig         []byte
		errContains string
	}{
		{
			name:        "small-order identity public key with forged signature",
			pubKey:      identityPoint,
			sig:         forgedSig,
			errContains: "invalid Ed25519 public key",
		},
		{
			name:        "non-canonical y >= p public key",
			pubKey:      nonCanonicalY,
			sig:         forgedSig,
			errContains: "invalid Ed25519 public key",
		},
		{
			name:        "non-canonical sign bit public key",
			pubKey:      nonCanonicalSign,
			sig:         forgedSig,
			errContains: "invalid Ed25519 public key",
		},
		{
			name:        "small-order R point in signature",
			pubKey:      []byte(validPub),
			sig:         forgedSig,
			errContains: "invalid Ed25519 signature",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cred := &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ED25519,
				PublicKey: tc.pubKey,
				Signature: tc.sig,
			}
			req := &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{PublicKey: cred},
				Message:    msgHash[:],
			}

			leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
			assert.ErrorContains(t, err, tc.errContains)
			assert.Nil(t, leafBytes)

			entryHash, err := ToEntryHash(msgHash[:], cred)
			assert.ErrorContains(t, err, tc.errContains)
			assert.Nil(t, entryHash)
		})
	}
}

func TestToLogEntry_SignatureBinding(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rawPub := []byte(pub)

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	t.Run("wrong receipt type in signed payload", func(t *testing.T) {
		msgHash, vHash, payload := generateTestPayload(ReceiptTypeMLDSA44, rawPub)
		sig := ed25519.Sign(priv, payload)
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_PublicKey{
				PublicKey: &pb.PublicKeyCredential{
					Algorithm: pb.PublicKeyCredential_ED25519,
					PublicKey: rawPub,
					Signature: sig,
					Context:   vHash[:],
				},
			},
			Message: msgHash[:],
		}
		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid signature")
		assert.Nil(t, leafBytes)
	})

	t.Run("wrong leaf owner in signed payload", func(t *testing.T) {
		msgHash, vHash, payload := generateTestPayload(ReceiptTypeEd25519, []byte(otherPub))
		sig := ed25519.Sign(priv, payload)
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_PublicKey{
				PublicKey: &pb.PublicKeyCredential{
					Algorithm: pb.PublicKeyCredential_ED25519,
					PublicKey: rawPub,
					Signature: sig,
					Context:   vHash[:],
				},
			},
			Message: msgHash[:],
		}
		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid signature")
		assert.Nil(t, leafBytes)
	})

	t.Run("legacy domain separator rejected", func(t *testing.T) {
		msgHash := sha256.Sum256([]byte("test message"))
		msgDoubleHash := sha256.Sum256(msgHash[:])
		legacyPayload := append([]byte("c2sp.org/identity-transparency/v1"), 0x00)
		legacyPayload = append(legacyPayload, msgDoubleHash[:]...)
		sig := ed25519.Sign(priv, legacyPayload)
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_PublicKey{
				PublicKey: &pb.PublicKeyCredential{
					Algorithm: pb.PublicKeyCredential_ED25519,
					PublicKey: rawPub,
					Signature: sig,
				},
			},
			Message: msgHash[:],
		}
		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid signature")
		assert.Nil(t, leafBytes)
	})
}

func TestToLogEntry_MLDSA(t *testing.T) {
	req := generateValidMLDSARequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	leafBytes, extraData, err := ToLogEntry(context.Background(), req, algReg, nil)
	require.NoError(t, err)
	require.Len(t, leafBytes, 2+5*sha256.Size)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, ReceiptTypeMLDSA44, leafBytes[1])
	assert.Equal(t, fmt.Appendf(nil, "%s:%s", ContextKeyName, hex.EncodeToString(req.GetPublicKey().GetContext())), extraData)

	leafOwnerHash := sha256.Sum256(req.GetPublicKey().GetPublicKey())
	assert.Equal(t, leafOwnerHash[:], leafBytes[2:34]) // H(raw ML-DSA-44 pubkey)

	msgHash := sha256.Sum256(req.GetMessage())
	assert.Equal(t, msgHash[:], leafBytes[34:66])

	k1 := sha256.Sum256([]byte(ContextKeyName))
	kDoubleHash := sha256.Sum256(k1[:])
	assert.Equal(t, kDoubleHash[:], leafBytes[66:98])

	vDoubleHash := sha256.Sum256(req.GetPublicKey().GetContext())
	assert.Equal(t, vDoubleHash[:], leafBytes[98:130])

	sigHash := sha256.Sum256(req.GetPublicKey().GetSignature())
	assert.Equal(t, sigHash[:], leafBytes[130:162])
}

func TestToLogEntry_MLDSA_NonEmptyContextRejected(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	rawPub := priv.PublicKey().Bytes()
	msgHash, vHash, payload := generateTestPayload(ReceiptTypeMLDSA44, rawPub)
	sig, err := priv.Sign(nil, payload, &mldsa.Options{Context: "non-empty"})
	require.NoError(t, err)

	cred := &pb.PublicKeyCredential{
		Algorithm: pb.PublicKeyCredential_ML_DSA_44,
		PublicKey: rawPub,
		Signature: sig,
		Context:   vHash[:],
	}
	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{PublicKey: cred},
		Message:    msgHash[:],
	}

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.ErrorContains(t, err, "invalid signature")
	assert.Nil(t, leafBytes)

	entryHash, err := ToEntryHash(msgHash[:], cred)
	assert.ErrorContains(t, err, "invalid signature")
	assert.Nil(t, entryHash)
}

func TestToLogEntry_InvalidSignature_MLDSA(t *testing.T) {
	req := generateValidMLDSARequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	// Invalidate the signature by flipping the first byte
	req.GetPublicKey().Signature[0] ^= 0xFF

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidSignatureLength(t *testing.T) {
	req := generateValidRequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	req.GetPublicKey().Signature = []byte("short-sig")

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature length, must be 64 bytes for Ed25519")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidSignatureLength_MLDSA(t *testing.T) {
	req := generateValidMLDSARequest(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	req.GetPublicKey().Signature = []byte("short-sig")

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature length, must be 2420 bytes for ML-DSA-44")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_UnsupportedAlgorithm(t *testing.T) {
	req := generateValidRequest(t)
	// Client algorithm registry does not permit pure Ed25519
	algReg, err := algorithmregistry.AlgorithmRegistry(nil)
	require.NoError(t, err)

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported entry algorithm for Ed25519 key, digest none")
	assert.Nil(t, leafBytes)

	// Identity algorithm registry restricted to Ed25519 rejects ML-DSA-44
	edOnlyReg, err := algorithmregistry.IdentityAlgorithmRegistry([]string{"ed25519"})
	require.NoError(t, err)
	mldsaReq := generateValidMLDSARequest(t)
	leafBytes, _, err = ToLogEntry(context.Background(), mldsaReq, edOnlyReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported entry algorithm for ML-DSA key, parameter set ML-DSA-44, digest none")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidPublicKey(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	t.Run("Ed25519 SPKI DER rejected", func(t *testing.T) {
		req := generateValidRequest(t)
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		spkiDER, err := x509.MarshalPKIXPublicKey(pub)
		require.NoError(t, err)
		req.GetPublicKey().PublicKey = spkiDER

		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid public key length, must be 32 bytes for Ed25519")
		assert.Nil(t, leafBytes)
	})

	t.Run("ML-DSA-44 SPKI DER rejected", func(t *testing.T) {
		req := generateValidMLDSARequest(t)
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		spkiDER, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
		require.NoError(t, err)
		req.GetPublicKey().PublicKey = spkiDER

		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid public key length, must be 1312 bytes for ML-DSA-44")
		assert.Nil(t, leafBytes)
	})

	t.Run("ML-DSA-65 raw key rejected", func(t *testing.T) {
		req := generateValidMLDSARequest(t)
		mldsa65Priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		req.GetPublicKey().PublicKey = mldsa65Priv.PublicKey().Bytes()

		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid public key length, must be 1312 bytes for ML-DSA-44")
		assert.Nil(t, leafBytes)
	})
}

func TestValidate(t *testing.T) {
	validReq := generateValidRequest(t)

	tests := []struct {
		name        string
		mutate      func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001
		errContains string
	}{
		{
			name:        "nil request",
			mutate:      func(_ *pb.IdentityRequestV001) *pb.IdentityRequestV001 { return nil },
			errContains: "request is nil",
		},
		{
			name: "missing credential",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.Credential = nil
				return r
			},
			errContains: "unsupported or missing credential type",
		},
		{
			name: "unspecified algorithm",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.GetPublicKey().Algorithm = pb.PublicKeyCredential_ALGORITHM_UNSPECIFIED
				return r
			},
			errContains: "unsupported or missing public key algorithm",
		},
		{
			name: "unknown algorithm",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.GetPublicKey().Algorithm = pb.PublicKeyCredential_Algorithm(99)
				return r
			},
			errContains: "unsupported or missing public key algorithm",
		},
		{
			name: "empty public key",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.GetPublicKey().PublicKey = nil
				return r
			},
			errContains: "public key is empty",
		},
		{
			name: "empty signature",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.GetPublicKey().Signature = nil
				return r
			},
			errContains: "signature is empty",
		},
		{
			name: "invalid context size",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.GetPublicKey().Context = []byte("short")
				return r
			},
			errContains: "invalid context value hash size",
		},
		{
			name: "invalid message size",
			mutate: func(r *pb.IdentityRequestV001) *pb.IdentityRequestV001 {
				r.Message = []byte("short")
				return r
			},
			errContains: "invalid message hash size",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reqCopy := &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{
					PublicKey: &pb.PublicKeyCredential{
						Algorithm: validReq.GetPublicKey().GetAlgorithm(),
						PublicKey: validReq.GetPublicKey().GetPublicKey(),
						Signature: validReq.GetPublicKey().GetSignature(),
						Context:   validReq.GetPublicKey().GetContext(),
					},
				},
				Message: validReq.GetMessage(),
			}
			err := validate(tc.mutate(reqCopy))
			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.errContains)
		})
	}
}

func TestToEntryHash(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	tests := []struct {
		name string
		req  *pb.IdentityRequestV001
	}{
		{
			name: "Ed25519",
			req:  generateValidRequest(t),
		},
		{
			name: "ML-DSA-44",
			req:  generateValidMLDSARequest(t),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leafBytes, _, err := ToLogEntry(context.Background(), tc.req, algReg, nil)
			require.NoError(t, err)

			expectedHash := rfc6962.DefaultHasher.HashLeaf(leafBytes)

			h, err := ToEntryHash(tc.req.Message, tc.req.GetPublicKey())
			require.NoError(t, err)
			assert.Equal(t, expectedHash, h)
		})
	}

	_, err = ToEntryHash(bytes.Repeat([]byte{0x01}, 32), nil)
	assert.ErrorContains(t, err, "public key credential is nil")

	_, err = ToEntryHash([]byte("short"), generateValidRequest(t).GetPublicKey())
	assert.ErrorContains(t, err, "invalid message hash size")
}

// TestKnownAnswerVectors checks deterministic Ed25519 and OIDC leaf bytes and
// RFC 6962 entry hashes against independently computed C2SP/C2SP#244 vectors.
func TestKnownAnswerVectors(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	msgHash := sha256.Sum256([]byte("c2sp-identity-transparency-kat-message"))

	t.Run("Ed25519", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
		priv := ed25519.NewKeyFromSeed(seed)
		rawPub := []byte(priv.Public().(ed25519.PublicKey))
		require.Equal(t, "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12", hex.EncodeToString(rawPub))

		ctxHash := sha256.Sum256([]byte("c2sp-identity-transparency-kat-context"))
		sig, err := hex.DecodeString("69ab68f790c8de3ec1fafef7836ce5ba62e16ed3917da3ad63cb0c436d88d8f22a3cec1f3b70f3a278124f480aac37221ea82cd9d33b899382257e1ff0b3e206")
		require.NoError(t, err)

		cred := &pb.PublicKeyCredential{
			Algorithm: pb.PublicKeyCredential_ED25519,
			PublicKey: rawPub,
			Signature: sig,
			Context:   ctxHash[:],
		}
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_PublicKey{PublicKey: cred},
			Message:    msgHash[:],
		}

		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		require.NoError(t, err)
		assert.Equal(t,
			"01013097e2dee2cb4a34b53840cdb705aed71067c36f68db0e0f559c3f3fa04331"+
				"5f09ec6135dc86bcc939d8933d5a2ea0587a149d00a02da178a47519f2215519"+
				"02b91ddd26f104c7b05ddf760898219215fc2bd0a37374aeed6723cc98deddf3"+
				"e5dd19b8ab25f80ab2a5c64f81507227622ff9aa932b148d6b85f90c10942e49"+
				"91d627dda63bec37cd7e8671b873b5febf0a806507ab186822f6ee839afd86113e",
			hex.EncodeToString(leafBytes),
		)

		entryHash, err := ToEntryHash(msgHash[:], cred)
		require.NoError(t, err)
		assert.Equal(t, "568d8f1edbcdb5b2e0d000d5f3ef52bb9e4b24a306bb0b265eeb912ab159a5f0", hex.EncodeToString(entryHash))
	})

	t.Run("OIDC", func(t *testing.T) {
		claims := map[string]string{
			"issuer":   "https://issuer.example.com",
			"identity": "alice@example.com",
			"subject":  "sub-123",
		}

		leafBytes := computeOIDCLeaf(msgHash[:], claims["issuer"], claims)
		assert.Equal(t,
			"0100605ec2f11533f3f2274ec7d304db418b49f991bba3c7d27b1d2a1e4e1575"+
				"c67809ec6135dc86bcc939d8933d5a2ea0587a149d00a02da178a47519f22155"+
				"1902513b86615d7fe8bbfc673b4e95887b10bae168c05a5c4c56ad1817e51d4e"+
				"32192cef309e603b6b51b921f952436aaa583997c40051a021260c4f5e34f39e"+
				"1b5c56cc7de0fa89cfd77c7ca4b58d1bb05a637ebf40c26bfc816ee7687ae780"+
				"f331645ccc1c848c02535112271151137024a3d92a7a25657b5e8d5598182a92"+
				"6c0be5eee10201a3e7b34a84bd269deb57c70c5b5cf691414641ff794d35dbc7"+
				"514a5eaa9f470426de234ad4ce15ab77cf84c12e504100c928161aaab4c586f7"+
				"de30e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			hex.EncodeToString(leafBytes),
		)

		entryHash, err := ToOIDCEntryHash(msgHash[:], claims)
		require.NoError(t, err)
		assert.Equal(t, "12661ddfc954ca5b8c33f5257e4028eb02b6ce4e28e333673c43c55d69a73bc2", hex.EncodeToString(entryHash))
	})
}

func TestValidate_OidcEmptyToken(t *testing.T) {
	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: "",
			},
		},
		Message: bytes.Repeat([]byte{0x00}, 32),
	}

	err := validate(req)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "oidc token is empty")
}

func TestToLogEntry_OidcInvalidToken(t *testing.T) {
	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: "invalid.token.here",
			},
		},
		Message: bytes.Repeat([]byte{0x00}, 32),
	}

	leafBytes, _, err := ToLogEntry(context.Background(), req, nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "oidc config must be provided")
	assert.Nil(t, leafBytes)

	cfg, err := config.Read([]byte("{}"))
	require.NoError(t, err)
	ctx := config.With(context.Background(), cfg)
	pool := server.NewIssuerPool(cfg)

	leafBytes, _, err = ToLogEntry(ctx, req, nil, pool)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to authenticate token")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_OidcValid(t *testing.T) {
	ctx := context.Background()
	m := newMockOIDC(t)
	defer m.server.Close()

	cfgJSON := fmt.Sprintf(`{
		"OIDCIssuers": {
			"%s": {
				"IssuerURL": "%s",
				"ClientID":  "sigstore",
				"Type":      "email"
			}
		}
	}`, m.server.URL, m.server.URL)
	cfg, err := config.Read([]byte(cfgJSON))
	require.NoError(t, err)
	ctx = config.With(ctx, cfg)
	pool := server.NewIssuerPool(cfg)

	tok := m.token(t, "test-sub", "foo@example.com")
	msgHash := sha256.Sum256([]byte("test message"))
	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: tok,
			},
		},
		Message: msgHash[:],
	}

	leafBytes, extraData, err := ToLogEntry(ctx, req, nil, pool)
	require.NoError(t, err)
	expectedClaims := map[string]string{
		"identity": "foo@example.com",
		"issuer":   m.server.URL,
		"subject":  "test-sub",
	}
	assert.Equal(t, fmt.Appendf(nil, "identity:foo@example.com\nissuer:%s\nsubject:test-sub", m.server.URL), extraData)

	// Expected leaf layout:
	// 1B version (0x01) + 1B ReceiptType (0x00) + 32B SHA256(issuer) + 32B SHA256(msgHash) +
	// 3 * 64B sorted (SHA256(SHA256(name)) || SHA256(SHA256(val))) + 32B SHA256("")
	expectedLen := 2 + 32 + 32 + len(expectedClaims)*64 + 32
	require.Len(t, leafBytes, expectedLen)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, ReceiptTypeNull, leafBytes[1])

	expectedOwnerHash := sha256.Sum256([]byte(m.server.URL))
	assert.Equal(t, expectedOwnerHash[:], leafBytes[2:34])

	expectedMsgDoubleHash := sha256.Sum256(msgHash[:])
	assert.Equal(t, expectedMsgDoubleHash[:], leafBytes[34:66])

	type nvHash struct {
		n [32]byte
		v [32]byte
	}
	var expectedPairs []nvHash
	for k, v := range expectedClaims {
		nh := sha256.Sum256([]byte(k))
		vh := sha256.Sum256([]byte(v))
		expectedPairs = append(expectedPairs, nvHash{
			n: sha256.Sum256(nh[:]),
			v: sha256.Sum256(vh[:]),
		})
	}
	slices.SortFunc(expectedPairs, func(a, b nvHash) int {
		return bytes.Compare(a.n[:], b.n[:])
	})
	offset := 66
	for _, p := range expectedPairs {
		assert.Equal(t, p.n[:], leafBytes[offset:offset+32])
		assert.Equal(t, p.v[:], leafBytes[offset+32:offset+64])
		offset += 64
	}
	expectedNullReceipt := sha256.Sum256(nil)
	assert.Equal(t, expectedNullReceipt[:], leafBytes[offset:offset+32])
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex.EncodeToString(leafBytes[offset:offset+32]))
}

func TestToOIDCEntryHash(t *testing.T) {
	ctx := context.Background()
	m := newMockOIDC(t)
	defer m.server.Close()

	cfgJSON := fmt.Sprintf(`{
		"OIDCIssuers": {
			"%s": {
				"IssuerURL": "%s",
				"ClientID":  "sigstore",
				"Type":      "email"
			}
		}
	}`, m.server.URL, m.server.URL)
	cfg, err := config.Read([]byte(cfgJSON))
	require.NoError(t, err)
	ctx = config.With(ctx, cfg)
	pool := server.NewIssuerPool(cfg)

	tok := m.token(t, "test-sub", "foo@example.com")
	msgHash := sha256.Sum256([]byte("test message"))
	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: tok,
			},
		},
		Message: msgHash[:],
	}

	leafBytes, _, err := ToLogEntry(ctx, req, nil, pool)
	require.NoError(t, err)
	expectedHash := rfc6962.DefaultHasher.HashLeaf(leafBytes)

	claims := map[string]string{
		"identity": "foo@example.com",
		"issuer":   m.server.URL,
		"subject":  "test-sub",
	}
	gotHash, err := ToOIDCEntryHash(msgHash[:], claims)
	require.NoError(t, err)
	assert.Equal(t, expectedHash, gotHash)

	_, err = ToOIDCEntryHash([]byte("short"), claims)
	assert.ErrorContains(t, err, "invalid message hash size")

	delete(claims, "issuer")
	_, err = ToOIDCEntryHash(msgHash[:], claims)
	assert.ErrorContains(t, err, "issuer claim is missing or empty")
}
