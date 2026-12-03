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
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/rekor-tiles/v2/internal/algorithmregistry"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/transparency-dev/merkle/rfc6962"
)

const (
	SpecDomainSeparator = "c2sp.org/identity-transparency"
	LeafVersion         = byte(0x01)
	ReceiptTypeNull     = byte(0x00)
	ReceiptTypeEd25519  = byte(0x01)
	ReceiptTypeMLDSA44  = byte(0x02)
	// ReceiptType 0x03 (Hybrid-Ed25519-ML-DSA-44-sshsig) is reserved pending draft standardization.
	ContextKeyName = "context"
)

type hashedNameValue struct {
	nameDoubleHash [sha256.Size]byte
	valDoubleHash  [sha256.Size]byte
}

func validatePublicKeyCredential(cred *pb.PublicKeyCredential) error {
	if cred == nil {
		return errors.New("public key credential is nil")
	}
	switch cred.GetAlgorithm() {
	case pb.PublicKeyCredential_ED25519, pb.PublicKeyCredential_ML_DSA_44:
	default:
		return errors.New("unsupported or missing public key algorithm")
	}
	if len(cred.GetPublicKey()) == 0 {
		return errors.New("public key is empty")
	}
	if len(cred.GetSignature()) == 0 {
		return errors.New("signature is empty")
	}
	if len(cred.GetContext()) > 0 && len(cred.GetContext()) != sha256.Size {
		return errors.New("invalid context value hash size, must be 32 bytes")
	}
	return nil
}

func validate(req *pb.IdentityRequestV001) error {
	if req == nil {
		return errors.New("request is nil")
	}

	switch cred := req.Credential.(type) {
	case *pb.IdentityRequestV001_PublicKey:
		if err := validatePublicKeyCredential(cred.PublicKey); err != nil {
			return err
		}
	case *pb.IdentityRequestV001_Oidc:
		if len(cred.Oidc.GetToken()) == 0 {
			return errors.New("oidc token is empty")
		}
	default:
		return errors.New("unsupported or missing credential type")
	}

	if len(req.GetMessage()) != sha256.Size {
		return errors.New("invalid message hash size, must be 32 bytes")
	}

	return nil
}

// computeLeafPrefix builds the leaf entry bytes preceding Hash(receipt):
// 0x01 || ReceiptType || Hash(leaf owner) || Hash(message) || sorted(Hash(Hash(name)) || Hash(Hash(value))).
func computeLeafPrefix(receiptType byte, leafOwnerHash [sha256.Size]byte, message []byte, pairs []hashedNameValue) []byte {
	prefix := make([]byte, 0, 2+2*sha256.Size+len(pairs)*2*sha256.Size)
	prefix = append(prefix, LeafVersion, receiptType)
	prefix = append(prefix, leafOwnerHash[:]...)

	msgHash := sha256.Sum256(message)
	prefix = append(prefix, msgHash[:]...)

	if len(pairs) > 1 {
		// Sort context name-value pairs lexicographically by the double-hashed name for determinism.
		slices.SortFunc(pairs, func(a, b hashedNameValue) int {
			return bytes.Compare(a.nameDoubleHash[:], b.nameDoubleHash[:])
		})
	}
	for _, p := range pairs {
		prefix = append(prefix, p.nameDoubleHash[:]...)
		prefix = append(prefix, p.valDoubleHash[:]...)
	}
	return prefix
}

// computeSignaturePayload returns the signed message over the domain separator,
// NUL byte, and full leaf prefix before Hash(receipt).
func computeSignaturePayload(leafPrefix []byte) []byte {
	payload := make([]byte, 0, len(SpecDomainSeparator)+1+len(leafPrefix))
	payload = append(payload, SpecDomainSeparator...)
	payload = append(payload, 0x00)
	payload = append(payload, leafPrefix...)
	return payload
}

func appendReceiptHash(leafPrefix []byte, receiptHash [sha256.Size]byte) []byte {
	leaf := make([]byte, 0, len(leafPrefix)+sha256.Size)
	leaf = append(leaf, leafPrefix...)
	leaf = append(leaf, receiptHash[:]...)
	return leaf
}

func computeOIDCLeaf(message []byte, issuer string, oidcClaims map[string]string) []byte {
	pairs := make([]hashedNameValue, 0, len(oidcClaims))
	// Double-hash each extracted OIDC claim name and value: SHA256(SHA256(name)) and SHA256(SHA256(value)).
	for k, v := range oidcClaims {
		nameHash := sha256.Sum256([]byte(k))
		valHash := sha256.Sum256([]byte(v))
		pairs = append(pairs, hashedNameValue{
			nameDoubleHash: sha256.Sum256(nameHash[:]),
			valDoubleHash:  sha256.Sum256(valHash[:]),
		})
	}
	leafOwnerHash := sha256.Sum256([]byte(issuer))
	leafPrefix := computeLeafPrefix(ReceiptTypeNull, leafOwnerHash, message, pairs)
	// NULL receipt (0x00): the receipt is the empty byte string "", so Hash(receipt) is SHA-256("").
	// In a future revision, a receipt type may be defined for a zero-knowledge proof over
	// a valid identity token instead.
	nullReceiptHash := sha256.Sum256(nil)
	return appendReceiptHash(leafPrefix, nullReceiptHash)
}

func publicKeyToLogEntry(cred *pb.PublicKeyCredential, message []byte, algorithmRegistry *signature.AlgorithmRegistryConfig) ([]byte, []byte, error) {
	pubKey := cred.GetPublicKey()
	sig := cred.GetSignature()

	var (
		pub         crypto.PublicKey
		receiptType byte
		verify      func(payload []byte) error
	)
	switch cred.GetAlgorithm() {
	case pb.PublicKeyCredential_ED25519:
		if len(pubKey) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("invalid public key length, must be %d bytes for Ed25519", ed25519.PublicKeySize)
		}
		if len(sig) != ed25519.SignatureSize {
			return nil, nil, fmt.Errorf("invalid signature length, must be %d bytes for Ed25519", ed25519.SignatureSize)
		}
		edPub := ed25519.PublicKey(pubKey)
		if err := cryptoutils.ValidateEd25519PublicKey(edPub); err != nil {
			return nil, nil, fmt.Errorf("invalid Ed25519 public key: %w", err)
		}
		if err := cryptoutils.ValidateEd25519SignatureR(sig); err != nil {
			return nil, nil, fmt.Errorf("invalid Ed25519 signature: %w", err)
		}
		pub = edPub
		receiptType = ReceiptTypeEd25519
		verify = func(payload []byte) error {
			if !ed25519.Verify(edPub, payload, sig) {
				return errors.New("invalid signature")
			}
			return nil
		}

	case pb.PublicKeyCredential_ML_DSA_44:
		if len(pubKey) != mldsa.MLDSA44().PublicKeySize() {
			return nil, nil, fmt.Errorf("invalid public key length, must be %d bytes for ML-DSA-44", mldsa.MLDSA44().PublicKeySize())
		}
		if len(sig) != mldsa.MLDSA44().SignatureSize() {
			return nil, nil, fmt.Errorf("invalid signature length, must be %d bytes for ML-DSA-44", mldsa.MLDSA44().SignatureSize())
		}
		mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pubKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse ML-DSA-44 public key: %w", err)
		}
		pub = mldsaPub
		receiptType = ReceiptTypeMLDSA44
		verify = func(payload []byte) error {
			if err := mldsa.Verify(mldsaPub, payload, sig, nil); err != nil {
				return errors.New("invalid signature")
			}
			return nil
		}

	default:
		return nil, nil, errors.New("unsupported or missing public key algorithm")
	}

	if algorithmRegistry != nil {
		valid, err := algorithmregistry.CheckAlgorithm(pub, crypto.Hash(0), algorithmRegistry)
		if err != nil {
			return nil, nil, fmt.Errorf("checking entry algorithm: %w", err)
		}
		if !valid {
			return nil, nil, &algorithmregistry.UnsupportedAlgorithm{Pub: pub, Alg: crypto.Hash(0)}
		}
	}

	var pairs []hashedNameValue
	var extraData []byte
	if contextBytes := cred.GetContext(); len(contextBytes) > 0 {
		k1 := sha256.Sum256([]byte(ContextKeyName))
		pairs = []hashedNameValue{{
			nameDoubleHash: sha256.Sum256(k1[:]),
			valDoubleHash:  sha256.Sum256(contextBytes),
		}}
		extraData = fmt.Appendf(nil, "%s:%s", ContextKeyName, hex.EncodeToString(contextBytes))
	}

	leafOwnerHash := sha256.Sum256(pubKey)
	leafPrefix := computeLeafPrefix(receiptType, leafOwnerHash, message, pairs)
	payload := computeSignaturePayload(leafPrefix)

	if err := verify(payload); err != nil {
		return nil, nil, err
	}

	// Note: Rekor does not currently store the signature as a receipt
	// to prove a valid credential was provided. In a future revision,
	// Rekor will persist the signature in out-of-tree storage.
	sigHash := sha256.Sum256(sig)
	return appendReceiptHash(leafPrefix, sigHash), extraData, nil
}

// ToLogEntry validates an identity request, verifies its public key signature
// or OIDC credential, and returns the unhashed leaf format along with the
// formatted extraData bytes for the transparency log proof.
func ToLogEntry(ctx context.Context, req *pb.IdentityRequestV001, algorithmRegistry *signature.AlgorithmRegistryConfig, pool identity.IssuerPool) ([]byte, []byte, error) {
	if err := validate(req); err != nil {
		return nil, nil, err
	}

	switch cred := req.Credential.(type) {
	case *pb.IdentityRequestV001_PublicKey:
		if algorithmRegistry == nil {
			return nil, nil, errors.New("algorithm registry must be provided")
		}
		return publicKeyToLogEntry(cred.PublicKey, req.GetMessage(), algorithmRegistry)

	case *pb.IdentityRequestV001_Oidc:
		issuer, claims, err := extractOIDCClaims(ctx, cred.Oidc.GetToken(), pool)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to extract OIDC claims: %w", err)
		}

		var extraData []byte
		if len(claims) > 0 {
			names := make([]string, 0, len(claims))
			for k := range claims {
				names = append(names, k)
			}
			slices.Sort(names)
			contextPairs := make([]string, 0, len(names))
			for _, k := range names {
				contextPairs = append(contextPairs, fmt.Sprintf("%s:%s", k, claims[k]))
			}
			extraData = []byte(strings.Join(contextPairs, "\n"))
		}

		return computeOIDCLeaf(req.GetMessage(), issuer, claims), extraData, nil

	default:
		return nil, nil, errors.New("unsupported or missing credential type")
	}
}

// ToEntryHash validates a public key credential, verifies its signature over
// the leaf prefix, reconstructs the identity log entry, and returns its
// RFC 6962 entry hash.
func ToEntryHash(message []byte, cred *pb.PublicKeyCredential) ([]byte, error) {
	if err := validatePublicKeyCredential(cred); err != nil {
		return nil, err
	}
	if len(message) != sha256.Size {
		return nil, errors.New("invalid message hash size, must be 32 bytes")
	}
	leafBytes, _, err := publicKeyToLogEntry(cred, message, nil)
	if err != nil {
		return nil, err
	}
	return rfc6962.DefaultHasher.HashLeaf(leafBytes), nil
}

// ToOIDCEntryHash reconstructs the OIDC identity log entry from its message
// hash and claims map, and returns its entry hash. The claims map must contain
// a non-empty "issuer" key.
func ToOIDCEntryHash(message []byte, claims map[string]string) ([]byte, error) {
	issuer := claims["issuer"]
	if issuer == "" {
		return nil, errors.New("issuer claim is missing or empty")
	}
	if len(message) != sha256.Size {
		return nil, errors.New("invalid message hash size, must be 32 bytes")
	}
	leafBytes := computeOIDCLeaf(message, issuer, claims)
	return rfc6962.DefaultHasher.HashLeaf(leafBytes), nil
}
