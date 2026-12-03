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

//go:build e2e

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/sigstore/rekor-tiles/v2/pkg/client/read"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/sigstore/rekor-tiles/v2/pkg/note"
	"github.com/sigstore/rekor-tiles/v2/pkg/types/identity_v1"
	"github.com/sigstore/rekor-tiles/v2/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	f_note "github.com/transparency-dev/formats/note"
	tlogproof "github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	signednote "golang.org/x/mod/sumdb/note"
	"google.golang.org/protobuf/encoding/protojson"
)

var identityPosixConfig = backendConfig{
	ServerURL:   "http://localhost:3006",
	StorageURL:  "http://localhost:8001",
	ComposePath: "identity-posix-compose.yml",
}

var identityGCPConfig = backendConfig{
	ServerURL:   "http://localhost:3012",
	StorageURL:  "http://localhost:7081/tiles",
	ComposePath: "identity-gcp-compose.yml",
}

const (
	identityServerPublicKey = "./testdata/pki/mldsa-pub-key.pem"
	identityWitnessVKey     = "rekor-witness-test+0a24f7bd+BtJXRyNcK7dzPDBCZMsHgTG8O/g+yGm3jaWYzwzVQ9cuRzfZY5y1XnZM0D8IYXxYuNqhdGk6FcSIB2yBGajESPSnpFoE0lNltyIODwfXwVNjGhrqNW/p+xvuCkhmWZm6HAPvp9N+woZ2Mk1pnvm9Lhz7U1VBTZ7uA1+wqnDkVoL16bBpN3Na3ocsoDTUsw+NNBQk41DZHcnAfEqas0EAFOL+bo1F6NFdYTYkFtFuPDqyKlXtAfRX/qJxjdGvgoyhS941VFHDZK74OxLo3hYMieOImkj/QiwQ3sY2ufr4C3vEsHBiIZPn37X252ZY+xQXNS7x0xRowHInxla+Jtgg0IRSJHT3EGRtbADnX+jajakztXbLs1dhVbOzHgMI11BB3NVdv/KENQcY2Ssqlm70ra/h8foMNCl3loWXblOqwaKPzChZFIqo3L+Oy0CL0Yg6MT4Ge4pi6+8RJcdBQupmHtaAY1gCPodwqdWBuetcpmhaxJcpzMz5JyI8y6V6iRHOywOUTy1n8Rp4t32sX6s+mVEtXrI4AXXQtxj0DCr7YvbFHb2hYeLkVB+85lmHvMOvIYqjrTZsabOFqYZA3oG/t03RcZgrJir6zlT7WguiHMlFwR8hL2LMZrxv+AIIYwsgDCw4YybhhgKbOUgzs6gKwaM+FLEiGDwLYNxvIvSaUI6wa3s3aNQGZiNYO/8w7D1SU17i2P3NIoV3ZNM9vbvy2mCOAqBpzmSs7vPRuU9cpwjWavG9mir0342X8x+briBPKGU7BY3kZ2kTKSC/7Lj7UE1zVXsfBKDnwCmd1Hohugx8K2y307jGcdRipVNB/ruKWK40yXq/a/baillaGP/R8POdPmnUE7hSRbpqS6EnNxYmbhXQ0M/WB9hrEgt6nhUzBjXIiivmplLFbL45/2fK3Y5MqI7xjvSsN0V1DQGvbQcVh4Btb8w9AT/uQ1qsN4TynaxF/AVY6RV1jRQCygLt98dPxF/JClN4bUpaO0jefIgjgg3ZFA2g8Qb8K8KvZmLmkNzhkf+C3iiiZIr37vIpUeGBocTfCuSiXIIBsWEPYUWl/I3631c1utU7ktNUQMzkHgjQIUQcwEAQLIMiwhWdEtsPUBShntYVsxW52qtPGDdnm7jTT+Wyoiq6Gxd/q1r6RipudSRF0VDvMIB7fvSQ2fb0cwf6u40FbRNUf54Kr4uJp5OZHOVOUQruNDYDVxb/ORZJ1JV341WHf7yjpM0b8wQ+utf+tkG1aA+MJY4qDa1lVLQMVowybTXow+DeHhtpBWDFkmX3NYBY+rtwQYe2OdRwYuWTaMdtgkAkGnygvHrDeY4LUI1bmouv8Im4k+3w68q/QZeMUPb8UuIkkf58uAb+YMIem3PW2QuwScGz9yEUCkfrJB9QGSm4F6ENyj5iig1+y0xhu91UzTOnOSxCOe7rJhjKD2PkqjNnC7a28PLp4dOr069sRyQYk6O64WIWbVek8ClF1vx1JHxrIZgdj86qsOBIPC+O9q+p+yE+Z/cAO2LC0clYKMNS+jMpYal6wnGZQrMjNky3Tr3PyxvZSimu1J5wDRWLCyK7qBUYefaVyibbgVJng5/CNHWtJnhhX1zrWLsBDYkO+VNlM4BX0DOQmDVddNLS0IGequhrYjHof9mfTp0Bj5QnnKn9rHKH0CW/vjYR58t7vVeSCaIXFm9syz+LZLAvtITr50xob71w4a+HdL5Y6grbnlx6ZNOZotIw8r6NYZabhXHNsOm7dfY="
)

func TestIdentityPOSIX(t *testing.T) {
	t.Run("ReadWritePublicKey", func(t *testing.T) {
		testIdentityReadWrite(t, identityPosixConfig)
	})
	t.Run("ReadWriteOIDC", func(t *testing.T) {
		testIdentityOIDC(t, identityPosixConfig)
	})
}

func TestIdentityGCP(t *testing.T) {
	t.Run("ReadWritePublicKey", func(t *testing.T) {
		testIdentityReadWrite(t, identityGCPConfig)
	})
	t.Run("ReadWriteOIDC", func(t *testing.T) {
		testIdentityOIDC(t, identityGCPConfig)
	})
}

func verifyIdentityProof(t *testing.T, body, leafHash, expectedExtraData []byte, noteVerifiers []signednote.Verifier) (tlogproof.TLogProof, uint64) {
	t.Helper()
	var pr tlogproof.TLogProof
	require.NoError(t, pr.Unmarshal(body), "Response body should parse as TLogProof")

	cp, parsedNote, err := verify.VerifyWitnessedCheckpoint(string(pr.Checkpoint), noteVerifiers[0], noteVerifiers[1:]...)
	require.NoError(t, err, "Checkpoint should be valid")
	assert.Len(t, parsedNote.Sigs, 2, "Expected 2 valid signatures, from the log and witness")
	assert.Equal(t, expectedExtraData, pr.ExtraData)

	hashes := make([][]byte, 0, len(pr.Hashes))
	for _, h := range pr.Hashes {
		hashes = append(hashes, h[:])
	}
	assert.NoError(t, proof.VerifyInclusion(rfc6962.DefaultHasher, pr.Index, cp.Size, leafHash, hashes, cp.Hash), "Inclusion proof should be valid")
	return pr, cp.Size
}

func testIdentityReadWrite(t *testing.T, config backendConfig) {
	// get verifier needed for both read and write
	serverPubKeyPEM, err := os.ReadFile(identityServerPublicKey)
	require.NoError(t, err)
	serverPubKey, err := cryptoutils.UnmarshalPEMToPublicKey(serverPubKeyPEM)
	require.NoError(t, err)
	verifier, err := signature.LoadDefaultVerifier(serverPubKey)
	require.NoError(t, err)

	reader, err := read.NewReader(config.StorageURL, defaultRekorHostname, verifier)
	require.NoError(t, err)

	tests := []struct {
		name        string
		algorithm   pb.PublicKeyCredential_Algorithm
		receiptType byte
	}{
		{
			name:        "ED25519",
			algorithm:   pb.PublicKeyCredential_ED25519,
			receiptType: identity_v1.ReceiptTypeEd25519,
		},
		{
			name:        "ML_DSA_44",
			algorithm:   pb.PublicKeyCredential_ML_DSA_44,
			receiptType: identity_v1.ReceiptTypeMLDSA44,
		},
	}

	var (
		entriesCreated     int
		firstReqBody       []byte
		firstLeafHash      []byte
		firstExtraData     []byte
		firstIndex         uint64
		firstNoteVerifiers []signednote.Verifier
	)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			checkpoint, _, err := reader.ReadCheckpoint(ctx)
			require.NoError(t, err)
			initialTreeSize := checkpoint.Size

			// Create a message hash
			message := []byte("hello world")
			msgHash := sha256.Sum256(message)
			msgDoubleHash := sha256.Sum256(msgHash[:])

			contextKey := sha256.Sum256([]byte(identity_v1.ContextKeyName))
			contextVal := sha256.Sum256([]byte("bar"))
			keyDoubleHash := sha256.Sum256(contextKey[:])
			valDoubleHash := sha256.Sum256(contextVal[:])

			buildPayload := func(rawPub []byte) []byte {
				leafOwnerHash := sha256.Sum256(rawPub)
				payload := append([]byte(identity_v1.SpecDomainSeparator), 0x00, identity_v1.LeafVersion, tt.receiptType)
				payload = append(payload, leafOwnerHash[:]...)
				payload = append(payload, msgDoubleHash[:]...)
				payload = append(payload, keyDoubleHash[:]...)
				payload = append(payload, valDoubleHash[:]...)
				return payload
			}

			var pubBytes []byte
			var sig []byte

			switch tt.algorithm {
			case pb.PublicKeyCredential_ED25519:
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)

				pubBytes = []byte(pub)
				sig = ed25519.Sign(priv, buildPayload(pubBytes))
			case pb.PublicKeyCredential_ML_DSA_44:
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)

				pubBytes = priv.PublicKey().Bytes()
				sig, err = priv.Sign(nil, buildPayload(pubBytes), nil)
				require.NoError(t, err)
			}

			req := &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{
					PublicKey: &pb.PublicKeyCredential{
						Algorithm: tt.algorithm,
						PublicKey: pubBytes,
						Signature: sig,
						Context:   contextVal[:],
					},
				},
				Message: msgHash[:],
			}

			b, err := protojson.Marshal(req)
			require.NoError(t, err)

			url := fmt.Sprintf("%s/api/v2/log/entries", config.ServerURL)
			httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
			require.NoError(t, err)
			httpReq.Header.Set("Content-Type", "application/json")

			client := &http.Client{}
			resp, err := client.Do(httpReq)
			require.NoError(t, err)
			defer resp.Body.Close()

			respBody, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Equal(t, http.StatusCreated, resp.StatusCode, "Expected 201 Created, got: %s", string(respBody))

			// Ensure the response is a tlog-proof object
			t.Logf("Response body: %s", string(respBody))

			noteVerifier, err := note.NewNoteVerifier(defaultRekorHostname, verifier)
			require.NoError(t, err)

			witnessNoteVerifier, err := f_note.NewVerifierForCosignatureV1(identityWitnessVKey)
			require.NoError(t, err)

			noteVerifiers := []signednote.Verifier{noteVerifier, witnessNoteVerifier}
			expectedExtraData := fmt.Appendf(nil, "%s:%s", identity_v1.ContextKeyName, hex.EncodeToString(contextVal[:]))

			leafHash, err := identity_v1.ToEntryHash(tt.algorithm, pubBytes, sig, req.Message, contextVal[:])
			require.NoError(t, err)

			pr, _ := verifyIdentityProof(t, respBody, leafHash, expectedExtraData, noteVerifiers)
			assert.Equal(t, initialTreeSize, pr.Index, "Index should match the tree size from before uploading")

			// Submitting the same entry again should return 200 OK with a recalculated tlog-proof
			dupReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
			require.NoError(t, err)
			dupReq.Header.Set("Content-Type", "application/json")
			dupResp, err := client.Do(dupReq)
			require.NoError(t, err)
			defer dupResp.Body.Close()
			dupBody, err := io.ReadAll(dupResp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, dupResp.StatusCode, "Expected 200 OK, got: %s", string(dupBody))
			assert.Equal(t, "text/plain", dupResp.Header.Get("Content-Type"))
			assert.Empty(t, dupResp.Header.Get("x-log-index"))

			dupPr, _ := verifyIdentityProof(t, dupBody, leafHash, expectedExtraData, noteVerifiers)
			assert.Equal(t, pr.Index, dupPr.Index)

			entriesCreated++
			if firstReqBody == nil {
				firstReqBody = b
				firstLeafHash = leafHash
				firstExtraData = expectedExtraData
				firstIndex = pr.Index
				firstNoteVerifiers = noteVerifiers
			}
		})
	}

	// Resubmitting the first entry after subsequent writes have grown the tree should
	// return 200 OK with a freshly calculated proof against a larger checkpoint.
	t.Run("DuplicateAfterTreeGrowth", func(t *testing.T) {
		if entriesCreated < 2 {
			t.Skip("requires at least two entries to test duplicate proof after tree growth")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		url := fmt.Sprintf("%s/api/v2/log/entries", config.ServerURL)
		dupReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(firstReqBody))
		require.NoError(t, err)
		dupReq.Header.Set("Content-Type", "application/json")
		dupResp, err := (&http.Client{}).Do(dupReq)
		require.NoError(t, err)
		defer dupResp.Body.Close()
		dupBody, err := io.ReadAll(dupResp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, dupResp.StatusCode, "Expected 200 OK, got: %s", string(dupBody))
		assert.Equal(t, "text/plain", dupResp.Header.Get("Content-Type"))
		assert.Empty(t, dupResp.Header.Get("x-log-index"))

		dupPr, dupTreeSize := verifyIdentityProof(t, dupBody, firstLeafHash, firstExtraData, firstNoteVerifiers)
		assert.Equal(t, firstIndex, dupPr.Index)
		assert.Greater(t, dupTreeSize, firstIndex+1, "Duplicate proof should reference a newer, larger checkpoint")
		assert.NotEmpty(t, dupPr.Hashes, "Inclusion proof against a larger tree should include sibling hashes")
	})
}

func testIdentityOIDC(t *testing.T, config backendConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// get verifier needed for both read and write
	serverPubKeyPEM, err := os.ReadFile(identityServerPublicKey)
	require.NoError(t, err)
	serverPubKey, err := cryptoutils.UnmarshalPEMToPublicKey(serverPubKeyPEM)
	require.NoError(t, err)
	verifier, err := signature.LoadDefaultVerifier(serverPubKey)
	require.NoError(t, err)

	reader, err := read.NewReader(config.StorageURL, defaultRekorHostname, verifier)
	require.NoError(t, err)
	checkpoint, _, err := reader.ReadCheckpoint(ctx)
	require.NoError(t, err)
	initialTreeSize := checkpoint.Size

	fetchOIDCToken := func() string {
		t.Helper()
		tokResp, err := http.Get("http://localhost:8080/token?issuer=http://fakeoidc:8080")
		require.NoError(t, err)
		defer tokResp.Body.Close()
		require.Equal(t, http.StatusOK, tokResp.StatusCode)
		tokBytes, err := io.ReadAll(tokResp.Body)
		require.NoError(t, err)
		return string(tokBytes)
	}
	tok := fetchOIDCToken()

	// Create a random message hash
	message := make([]byte, 32)
	_, _ = rand.Read(message)
	msgHash := sha256.Sum256(message)

	req := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: tok,
			},
		},
		Message: msgHash[:],
	}

	b, err := protojson.Marshal(req)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/api/v2/log/entries", config.ServerURL)
	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	require.NoError(t, err)
	httpReq.Header.Set("Content-Type", "application/json")

	client := &http.Client{}
	resp, err := client.Do(httpReq)
	require.NoError(t, err)
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusCreated, resp.StatusCode, "Expected 201 Created, got: %s", string(respBody))

	// Ensure the response is a tlog-proof object
	t.Logf("Response body: %s", string(respBody))

	expectedExtraData := []byte("identity:foo@bar.com\nissuer:http://fakeoidc:8080\nsubject:foo@bar.com")

	noteVerifier, err := note.NewNoteVerifier(defaultRekorHostname, verifier)
	require.NoError(t, err)

	witnessNoteVerifier, err := f_note.NewVerifierForCosignatureV1(identityWitnessVKey)
	require.NoError(t, err)

	noteVerifiers := []signednote.Verifier{noteVerifier, witnessNoteVerifier}

	claims := map[string]string{
		"identity": "foo@bar.com",
		"issuer":   "http://fakeoidc:8080",
		"subject":  "foo@bar.com",
	}
	leafHash, err := identity_v1.ToOIDCEntryHash(req.Message, claims)
	require.NoError(t, err)

	pr, _ := verifyIdentityProof(t, respBody, leafHash, expectedExtraData, noteVerifiers)
	assert.Equal(t, initialTreeSize, pr.Index, "Index should match the tree size from before uploading")

	// Submitting the same digest with a fresh OIDC token should return 200 OK with a recalculated tlog-proof
	freshTok := fetchOIDCToken()
	if freshTok == tok {
		time.Sleep(time.Second)
		freshTok = fetchOIDCToken()
	}
	require.NotEqual(t, tok, freshTok, "Expected a distinct OIDC token for duplicate submission")
	dupPayload, err := protojson.Marshal(&pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{
			Oidc: &pb.OidcCredential{
				Token: freshTok,
			},
		},
		Message: msgHash[:],
	})
	require.NoError(t, err)

	dupReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(dupPayload))
	require.NoError(t, err)
	dupReq.Header.Set("Content-Type", "application/json")
	dupResp, err := client.Do(dupReq)
	require.NoError(t, err)
	defer dupResp.Body.Close()
	dupBody, err := io.ReadAll(dupResp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, dupResp.StatusCode, "Expected 200 OK, got: %s", string(dupBody))
	assert.Equal(t, "text/plain", dupResp.Header.Get("Content-Type"))
	assert.Empty(t, dupResp.Header.Get("x-log-index"))

	dupPr, _ := verifyIdentityProof(t, dupBody, leafHash, expectedExtraData, noteVerifiers)
	assert.Equal(t, pr.Index, dupPr.Index)
}
