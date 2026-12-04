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
	"crypto/mldsa"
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
	leafOwnerHash := sha256.Sum256(append([]byte{receiptType}, rawPubKey...))

	payload = []byte(SpecDomainSeparator)
	payload = append(payload, 0x00, LeafVersion)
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
	require.Len(t, leafBytes, 1+5*sha256.Size)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, fmt.Appendf(nil, "%s:%s", ContextKeyName, hex.EncodeToString(req.GetPublicKey().GetContext())), extraData)

	leafOwnerHash := sha256.Sum256(append([]byte{ReceiptTypeMLDSA44}, req.GetPublicKey().GetPublicKey()...))
	assert.Equal(t, leafOwnerHash[:], leafBytes[1:33]) // H(0x06 || raw ML-DSA-44 pubkey)

	msgHash := sha256.Sum256(req.GetMessage())
	assert.Equal(t, msgHash[:], leafBytes[33:65]) // H(H(data))

	k1 := sha256.Sum256([]byte(ContextKeyName))
	kDoubleHash := sha256.Sum256(k1[:])
	assert.Equal(t, kDoubleHash[:], leafBytes[65:97]) // H(H("context"))

	vDoubleHash := sha256.Sum256(req.GetPublicKey().GetContext())
	assert.Equal(t, vDoubleHash[:], leafBytes[97:129]) // H(H(contextVal))

	sigHash := sha256.Sum256(req.GetPublicKey().GetSignature())
	assert.Equal(t, sigHash[:], leafBytes[129:161]) // H(signature)
}

func TestToLogEntry_NoContext(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	rawPub := priv.PublicKey().Bytes()
	leafOwnerHash := sha256.Sum256(append([]byte{ReceiptTypeMLDSA44}, rawPub...))
	msgHash := sha256.Sum256([]byte("test message"))
	msgDoubleHash := sha256.Sum256(msgHash[:])

	payload := append([]byte(SpecDomainSeparator), 0x00, LeafVersion)
	payload = append(payload, leafOwnerHash[:]...)
	payload = append(payload, msgDoubleHash[:]...)
	sig, err := priv.Sign(nil, payload, nil)
	require.NoError(t, err)

	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{
			PublicKey: &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ML_DSA_44,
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
	require.Len(t, leafBytes, 1+3*sha256.Size)
	assert.Equal(t, LeafVersion, leafBytes[0])
	assert.Equal(t, leafOwnerHash[:], leafBytes[1:33])
	assert.Equal(t, msgDoubleHash[:], leafBytes[33:65])

	sigHash := sha256.Sum256(sig)
	assert.Equal(t, sigHash[:], leafBytes[65:97])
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

	// Invalidate the signature by flipping the first byte
	req.GetPublicKey().Signature[0] ^= 0xFF

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid signature")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_SignatureBinding(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	rawPub := priv.PublicKey().Bytes()

	otherPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherPub := otherPriv.PublicKey().Bytes()

	t.Run("wrong receipt type in signed payload", func(t *testing.T) {
		msgHash, vHash, payload := generateTestPayload(ReceiptTypeNull, rawPub)
		sig, err := priv.Sign(nil, payload, nil)
		require.NoError(t, err)
		req := &pb.IdentityRequestV001{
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
		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid signature")
		assert.Nil(t, leafBytes)
	})

	t.Run("wrong leaf owner in signed payload", func(t *testing.T) {
		msgHash, vHash, payload := generateTestPayload(ReceiptTypeMLDSA44, otherPub)
		sig, err := priv.Sign(nil, payload, nil)
		require.NoError(t, err)
		req := &pb.IdentityRequestV001{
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
		leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
		assert.ErrorContains(t, err, "invalid signature")
		assert.Nil(t, leafBytes)
	})

	t.Run("legacy domain separator rejected", func(t *testing.T) {
		msgHash := sha256.Sum256([]byte("test message"))
		leafPrefix := computeLeafPrefix(ReceiptTypeMLDSA44, rawPub, msgHash[:], nil)
		legacyPayload := append([]byte("c2sp.org/identity-transparency"), 0x00)
		legacyPayload = append(legacyPayload, leafPrefix...)
		sig, err := priv.Sign(nil, legacyPayload, nil)
		require.NoError(t, err)
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_PublicKey{
				PublicKey: &pb.PublicKeyCredential{
					Algorithm: pb.PublicKeyCredential_ML_DSA_44,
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

func TestToLogEntry_InvalidSignatureLength(t *testing.T) {
	req := generateValidRequest(t)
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
	// Client algorithm registry does not permit ML-DSA-44
	algReg, err := algorithmregistry.AlgorithmRegistry(nil)
	require.NoError(t, err)

	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported entry algorithm for ML-DSA key, parameter set ML-DSA-44, digest none")
	assert.Nil(t, leafBytes)
}

func TestToLogEntry_InvalidPublicKey(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	t.Run("ML-DSA-44 SPKI DER rejected", func(t *testing.T) {
		req := generateValidRequest(t)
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
		req := generateValidRequest(t)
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

	req := generateValidRequest(t)
	leafBytes, _, err := ToLogEntry(context.Background(), req, algReg, nil)
	require.NoError(t, err)

	expectedHash := rfc6962.DefaultHasher.HashLeaf(leafBytes)

	h, err := ToEntryHash(req.Message, req.GetPublicKey())
	require.NoError(t, err)
	assert.Equal(t, expectedHash, h)

	_, err = ToEntryHash(bytes.Repeat([]byte{0x01}, 32), nil)
	assert.ErrorContains(t, err, "public key credential is nil")

	_, err = ToEntryHash([]byte("short"), req.GetPublicKey())
	assert.ErrorContains(t, err, "invalid message hash size")
}

// TestKnownAnswerVectors checks deterministic ML-DSA-44 and OIDC leaf bytes and
// RFC 6962 entry hashes against independently computed c2sp.org/idleaf-tlog vectors.
func TestKnownAnswerVectors(t *testing.T) {
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	msgHash := sha256.Sum256([]byte("c2sp-idleaf-tlog-kat-message"))

	t.Run("ML-DSA-44", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize)
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		require.NoError(t, err)
		rawPub := priv.PublicKey().Bytes()
		ownerHash := sha256.Sum256(append([]byte{ReceiptTypeMLDSA44}, rawPub...))
		require.Equal(t, "8a28d0c302b0f890f222fcae0112a980456f5dfc407c7b98ce4fcb301fe40224", hex.EncodeToString(ownerHash[:]))

		ctxHash := sha256.Sum256([]byte("c2sp-idleaf-tlog-kat-context"))
		expectedPrefix, err := hex.DecodeString(
			"01" +
				"8a28d0c302b0f890f222fcae0112a980456f5dfc407c7b98ce4fcb301fe40224" +
				"add1414dad2b54c99fe2f92d70ad222b495a13a7177bd452da1f3076f4970439" +
				"b91ddd26f104c7b05ddf760898219215fc2bd0a37374aeed6723cc98deddf3e5" +
				"9e40e924521ccd9e6720972a292bd35858aa0a4c7b9e598a34bd9055d7867ed7",
		)
		require.NoError(t, err)
		payload := append([]byte(SpecDomainSeparator), 0x00)
		payload = append(payload, expectedPrefix...)
		sig, err := priv.SignDeterministic(payload, nil)
		require.NoError(t, err)
		sigHash := sha256.Sum256(sig)
		require.Equal(t, "46e4742b1f2a45d74cd69bb9b70cf72b53ca557e456b42eeacca44b5f071dec9", hex.EncodeToString(sigHash[:]))

		cred := &pb.PublicKeyCredential{
			Algorithm: pb.PublicKeyCredential_ML_DSA_44,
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
			"01"+
				"8a28d0c302b0f890f222fcae0112a980456f5dfc407c7b98ce4fcb301fe40224"+
				"add1414dad2b54c99fe2f92d70ad222b495a13a7177bd452da1f3076f4970439"+
				"b91ddd26f104c7b05ddf760898219215fc2bd0a37374aeed6723cc98deddf3e5"+
				"9e40e924521ccd9e6720972a292bd35858aa0a4c7b9e598a34bd9055d7867ed7"+
				"46e4742b1f2a45d74cd69bb9b70cf72b53ca557e456b42eeacca44b5f071dec9",
			hex.EncodeToString(leafBytes),
		)

		entryHash, err := ToEntryHash(msgHash[:], cred)
		require.NoError(t, err)
		assert.Equal(t, "8664cdce5548f53baf0acd1e1b47f362699c73d864cffa69266b5b6cb7b535b1", hex.EncodeToString(entryHash))
	})

	t.Run("OIDC", func(t *testing.T) {
		claims := map[string]string{
			"issuer":   "https://issuer.example.com",
			"identity": "alice@example.com",
			"subject":  "sub-123",
		}

		leafBytes := computeOIDCLeaf(msgHash[:], claims["issuer"], claims)
		assert.Equal(t,
			"01"+
				"76dfa4b574c0ff564422e6a4abe2b7518193538152967d19652983cfde0e0b0e"+
				"add1414dad2b54c99fe2f92d70ad222b495a13a7177bd452da1f3076f4970439"+
				"513b86615d7fe8bbfc673b4e95887b10bae168c05a5c4c56ad1817e51d4e3219"+
				"2cef309e603b6b51b921f952436aaa583997c40051a021260c4f5e34f39e1b5c"+
				"56cc7de0fa89cfd77c7ca4b58d1bb05a637ebf40c26bfc816ee7687ae780f331"+
				"645ccc1c848c02535112271151137024a3d92a7a25657b5e8d5598182a926c0b"+
				"e5eee10201a3e7b34a84bd269deb57c70c5b5cf691414641ff794d35dbc7514a"+
				"5eaa9f470426de234ad4ce15ab77cf84c12e504100c928161aaab4c586f7de30"+
				"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			hex.EncodeToString(leafBytes),
		)

		entryHash, err := ToOIDCEntryHash(msgHash[:], claims)
		require.NoError(t, err)
		assert.Equal(t, "0df0da8f5106638dd0a9e466583307aad056633f2cc13e04e2c5e9b0e4e796b2", hex.EncodeToString(entryHash))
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
	// 1B version (0x01) + 32B SHA256(0x00 || issuer) + 32B SHA256(msgHash) +
	// 3 * 64B sorted (SHA256(SHA256(name)) || SHA256(SHA256(val))) + 32B SHA256("")
	expectedLen := 1 + 32 + 32 + len(expectedClaims)*64 + 32
	require.Len(t, leafBytes, expectedLen)
	assert.Equal(t, LeafVersion, leafBytes[0])

	expectedOwnerHash := sha256.Sum256(append([]byte{ReceiptTypeNull}, m.server.URL...))
	assert.Equal(t, expectedOwnerHash[:], leafBytes[1:33])

	expectedMsgDoubleHash := sha256.Sum256(msgHash[:])
	assert.Equal(t, expectedMsgDoubleHash[:], leafBytes[33:65])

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
	offset := 65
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
