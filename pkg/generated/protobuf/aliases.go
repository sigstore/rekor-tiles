//
// Copyright 2026 The Sigstore Authors.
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

//nolint:revive,staticcheck // names match the generated code
package protobuf

import "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf/messages"

// The message types live in the messages package so that clients can use them
// without depending on gRPC. These aliases keep existing imports working.

type (
	CreateEntryRequest                         = messages.CreateEntryRequest
	CreateEntryRequest_DsseRequestV002         = messages.CreateEntryRequest_DsseRequestV002
	CreateEntryRequest_HashedRekordRequestV002 = messages.CreateEntryRequest_HashedRekordRequestV002
	// Deprecated: use HashedRekordLogEntryV002.
	DSSELogEntryV002 = messages.DSSELogEntryV002
	// Deprecated: use HashedRekordRequestV002.
	DSSERequestV002               = messages.DSSERequestV002
	Entry                         = messages.Entry
	HashedRekordLogEntryV002      = messages.HashedRekordLogEntryV002
	HashedRekordRequestV002       = messages.HashedRekordRequestV002
	IdentityRequestV001           = messages.IdentityRequestV001
	IdentityRequestV001_Oidc      = messages.IdentityRequestV001_Oidc
	IdentityRequestV001_PublicKey = messages.IdentityRequestV001_PublicKey
	OidcCredential                = messages.OidcCredential
	PublicKey                     = messages.PublicKey
	PublicKeyCredential           = messages.PublicKeyCredential
	PublicKeyCredential_Algorithm = messages.PublicKeyCredential_Algorithm
	Signature                     = messages.Signature
	Spec                          = messages.Spec
	Spec_DsseV002                 = messages.Spec_DsseV002
	Spec_HashedRekordV002         = messages.Spec_HashedRekordV002
	Verifier                      = messages.Verifier
	Verifier_PublicKey            = messages.Verifier_PublicKey
	Verifier_X509Certificate      = messages.Verifier_X509Certificate
)

const (
	PublicKeyCredential_ALGORITHM_UNSPECIFIED = messages.PublicKeyCredential_ALGORITHM_UNSPECIFIED
	PublicKeyCredential_ML_DSA_44             = messages.PublicKeyCredential_ML_DSA_44
)

var (
	PublicKeyCredential_Algorithm_name  = messages.PublicKeyCredential_Algorithm_name
	PublicKeyCredential_Algorithm_value = messages.PublicKeyCredential_Algorithm_value

	File_rekor_v2_dsse_proto         = messages.File_rekor_v2_dsse_proto
	File_rekor_v2_entry_proto        = messages.File_rekor_v2_entry_proto
	File_rekor_v2_hashedrekord_proto = messages.File_rekor_v2_hashedrekord_proto
	File_rekor_v2_identity_proto     = messages.File_rekor_v2_identity_proto
	File_rekor_v2_verifier_proto     = messages.File_rekor_v2_verifier_proto
)
