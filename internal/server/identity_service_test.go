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

package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/sigstore/fulcio/pkg/config"
	rekor_pb "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor-tiles/v2/internal/algorithmregistry"
	"github.com/sigstore/rekor-tiles/v2/internal/tessera"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/sigstore/rekor-tiles/v2/pkg/types/identity_v1"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/formats/proof"
	ttessera "github.com/transparency-dev/tessera"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type mockTransportStream struct {
	header metadata.MD
}

func (m *mockTransportStream) Method() string                 { return "" }
func (m *mockTransportStream) SendHeader(_ metadata.MD) error { return nil }
func (m *mockTransportStream) SetTrailer(_ metadata.MD) error { return nil }
func (m *mockTransportStream) SetHeader(md metadata.MD) error {
	m.header = metadata.Join(m.header, md)
	return nil
}

func counterValue(t *testing.T, name string) float64 {
	t.Helper()
	mfs, err := getMetrics().reg.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.GetMetric()) > 0 {
			return mf.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatalf("metric %q not found", name)
	return 0
}

func setupMockOIDC(t *testing.T) (*config.FulcioConfig, string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"))
	require.NoError(t, err)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "test-key", Algorithm: string(jose.RS256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	claims := struct {
		jwt.Claims
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}{
		Issuer:        srv.URL,
		Subject:       "test-sub",
		Audience:      jwt.Audience{"sigstore"},
		Expiry:        jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:      jwt.NewNumericDate(time.Now()),
		Email:         "foo@example.com",
		EmailVerified: true,
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)

	cfgJSON := fmt.Sprintf(`{
		"OIDCIssuers": {
			"%s": {
				"IssuerURL": "%s",
				"ClientID":  "sigstore",
				"Type":      "email"
			}
		}
	}`, srv.URL, srv.URL)
	cfg, err := config.Read([]byte(cfgJSON))
	require.NoError(t, err)

	return cfg, tok, srv.URL
}

func TestCreateIdentityEntry(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	rawPub := priv.PublicKey().Bytes()
	leafOwnerHash := sha256.Sum256(append([]byte{identity_v1.ReceiptTypeMLDSA44}, rawPub...))

	msgHash := sha256.Sum256([]byte("hello world"))
	payload := append([]byte(identity_v1.SpecDomainSeparator), 0x00, identity_v1.LeafVersion)
	payload = append(payload, leafOwnerHash[:]...)
	msgDoubleHash := sha256.Sum256(msgHash[:])
	payload = append(payload, msgDoubleHash[:]...)
	sig, err := priv.Sign(nil, payload, nil)
	require.NoError(t, err)

	contextVal := sha256.Sum256([]byte("bar"))
	contextPayload := append([]byte{}, payload...)
	k1 := sha256.Sum256([]byte(identity_v1.ContextKeyName))
	kDoubleHash := sha256.Sum256(k1[:])
	vDoubleHash := sha256.Sum256(contextVal[:])
	contextPayload = append(contextPayload, kDoubleHash[:]...)
	contextPayload = append(contextPayload, vDoubleHash[:]...)
	contextSig, err := priv.Sign(nil, contextPayload, nil)
	require.NoError(t, err)

	defaultAlgReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)
	disallowedAlgReg, err := algorithmregistry.AlgorithmRegistry(nil)
	require.NoError(t, err)

	oidcCfg, oidcTok, oidcIssuerURL := setupMockOIDC(t)

	validReq := &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_PublicKey{
			PublicKey: &pb.PublicKeyCredential{
				Algorithm: pb.PublicKeyCredential_ML_DSA_44,
				PublicKey: rawPub,
				Signature: sig,
			},
		},
		Message: msgHash[:],
	}

	proofHash := bytes.Repeat([]byte{0xab}, sha256.Size)

	tests := []struct {
		name              string
		req               *pb.IdentityRequestV001
		readOnly          bool
		algReg            *signature.AlgorithmRegistryConfig
		addFn             func() (*rekor_pb.TransparencyLogEntry, error)
		isDup             bool
		expectError       error
		expectedCode      codes.Code
		expectPanicMetric bool
		expectedExtraData []byte
	}{
		{
			name: "valid request",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{
					InclusionProof: &rekor_pb.InclusionProof{
						LogIndex:   1,
						Hashes:     [][]byte{proofHash},
						Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
					},
				}, nil
			},
		},
		{
			name: "valid request with context",
			req: &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{
					PublicKey: &pb.PublicKeyCredential{
						Algorithm: pb.PublicKeyCredential_ML_DSA_44,
						PublicKey: rawPub,
						Signature: contextSig,
						Context:   contextVal[:],
					},
				},
				Message: msgHash[:],
			},
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{
					InclusionProof: &rekor_pb.InclusionProof{
						LogIndex:   1,
						Hashes:     [][]byte{proofHash},
						Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
					},
				}, nil
			},
			expectedExtraData: fmt.Appendf(nil, "%s:%s", identity_v1.ContextKeyName, hex.EncodeToString(contextVal[:])),
		},
		{
			name: "valid oidc request",
			req: &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_Oidc{
					Oidc: &pb.OidcCredential{
						Token: oidcTok,
					},
				},
				Message: msgHash[:],
			},
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{
					InclusionProof: &rekor_pb.InclusionProof{
						LogIndex:   1,
						Hashes:     [][]byte{proofHash},
						Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
					},
				}, nil
			},
			expectedExtraData: fmt.Appendf(nil, "identity:foo@example.com\nissuer:%s\nsubject:test-sub", oidcIssuerURL),
		},
		{
			name:         "read-only mode",
			req:          validReq,
			readOnly:     true,
			addFn:        func() (*rekor_pb.TransparencyLogEntry, error) { return &rekor_pb.TransparencyLogEntry{}, nil },
			expectError:  fmt.Errorf("log frozen"),
			expectedCode: codes.Unimplemented,
		},
		{
			name: "failed validation",
			req: &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{
					PublicKey: &pb.PublicKeyCredential{
						Algorithm: pb.PublicKeyCredential_ML_DSA_44,
						PublicKey: rawPub,
						Signature: sig,
					},
				},
				Message: make([]byte, 31), // invalid message length
			},
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{}, nil
			},
			expectError:  fmt.Errorf("invalid identity request"),
			expectedCode: codes.InvalidArgument,
		},
		{
			name:         "disallowed algorithm",
			req:          validReq,
			algReg:       disallowedAlgReg,
			addFn:        func() (*rekor_pb.TransparencyLogEntry, error) { return &rekor_pb.TransparencyLogEntry{}, nil },
			expectError:  fmt.Errorf("invalid identity request"),
			expectedCode: codes.InvalidArgument,
		},
		{
			name: "unspecified algorithm",
			req: &pb.IdentityRequestV001{
				Credential: &pb.IdentityRequestV001_PublicKey{
					PublicKey: &pb.PublicKeyCredential{
						Algorithm: pb.PublicKeyCredential_ALGORITHM_UNSPECIFIED,
						PublicKey: rawPub,
						Signature: sig,
					},
				},
				Message: msgHash[:],
			},
			addFn:        func() (*rekor_pb.TransparencyLogEntry, error) { return &rekor_pb.TransparencyLogEntry{}, nil },
			expectError:  fmt.Errorf("invalid identity request"),
			expectedCode: codes.InvalidArgument,
		},
		{
			name:         "pushback",
			req:          validReq,
			addFn:        func() (*rekor_pb.TransparencyLogEntry, error) { return nil, ttessera.ErrPushback },
			expectError:  fmt.Errorf("reached max pushback; retry"),
			expectedCode: codes.Unavailable,
		},
		{
			name:         "context canceled",
			req:          validReq,
			addFn:        func() (*rekor_pb.TransparencyLogEntry, error) { return nil, context.Canceled },
			expectError:  fmt.Errorf("context canceled"),
			expectedCode: codes.Canceled,
		},
		{
			name: "duplicate entry",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{
					InclusionProof: &rekor_pb.InclusionProof{
						LogIndex:   1,
						Hashes:     [][]byte{proofHash},
						Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
					},
				}, nil
			},
			isDup: true,
		},
		{
			name: "failed integration",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return nil, fmt.Errorf("timed out")
			},
			expectError:  fmt.Errorf("failed to integrate entry"),
			expectedCode: codes.Unknown,
		},
		{
			name: "inclusion proof verification failure",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return nil, tessera.InclusionProofVerificationError{}
			},
			expectError:  fmt.Errorf("failed to integrate entry"),
			expectedCode: codes.Unknown,
		},
		{
			name: "tile read panic",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return nil, fmt.Errorf("building inclusion proof: %w", tessera.ErrTileReadPanic)
			},
			expectError:       fmt.Errorf("failed to integrate entry"),
			expectedCode:      codes.Unknown,
			expectPanicMetric: true,
		},
		{
			name: "index out of bounds",
			req:  validReq,
			addFn: func() (*rekor_pb.TransparencyLogEntry, error) {
				return &rekor_pb.TransparencyLogEntry{
					InclusionProof: &rekor_pb.InclusionProof{
						LogIndex:   -1,
						Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
					},
				}, nil
			},
			expectError:  fmt.Errorf("internal error, index out of bounds"),
			expectedCode: codes.Internal,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			storage := &mockStorage{
				addOrGetFn: func() (*rekor_pb.TransparencyLogEntry, bool, error) {
					tle, err := test.addFn()
					return tle, test.isDup, err
				},
			}
			algReg := test.algReg
			if algReg == nil {
				algReg = defaultAlgReg
			}
			server := NewIdentityServer(storage, test.readOnly, algReg, oidcCfg)

			beforeNew := counterValue(t, "rekor_v2_new_identity_entries")
			beforeDup := counterValue(t, "rekor_v2_duplicate_identity_entries")
			beforePanics := counterValue(t, "rekor_v2_grpc_req_panics_recovered_total")

			stream := &mockTransportStream{}
			ctx := grpc.NewContextWithServerTransportStream(context.Background(), stream)
			gotBody, gotErr := server.CreateEntry(ctx, test.req)
			if test.expectError == nil {
				require.NoError(t, gotErr)
				require.NotNil(t, gotBody)
				assert.Equal(t, "text/plain", gotBody.ContentType)

				if test.isDup {
					assert.Empty(t, stream.header.Get(httpStatusCodeHeader))
					assert.Empty(t, stream.header.Get(duplicateEntryHeader))
					assert.Equal(t, float64(0), counterValue(t, "rekor_v2_new_identity_entries")-beforeNew)
					assert.Equal(t, float64(1), counterValue(t, "rekor_v2_duplicate_identity_entries")-beforeDup)
				} else {
					assert.Equal(t, []string{"201"}, stream.header.Get(httpStatusCodeHeader))
					assert.Equal(t, float64(1), counterValue(t, "rekor_v2_new_identity_entries")-beforeNew)
					assert.Equal(t, float64(0), counterValue(t, "rekor_v2_duplicate_identity_entries")-beforeDup)
				}

				var p proof.TLogProof
				require.NoError(t, p.Unmarshal(gotBody.Data))
				assert.Equal(t, uint64(1), p.Index)
				require.Len(t, p.Hashes, 1)
				assert.Equal(t, proofHash, p.Hashes[0][:])
				assert.Equal(t, []byte("checkpoint\n"), p.Checkpoint)
				assert.Equal(t, test.expectedExtraData, p.ExtraData)
			} else {
				s, ok := status.FromError(gotErr)
				require.True(t, ok)
				assert.Equal(t, test.expectedCode, s.Code())
				assert.ErrorContains(t, gotErr, test.expectError.Error())
			}
			wantPanics := float64(0)
			if test.expectPanicMetric {
				wantPanics = 1
			}
			assert.Equal(t, wantPanics, counterValue(t, "rekor_v2_grpc_req_panics_recovered_total")-beforePanics)
		})
	}
}
