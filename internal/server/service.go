// Copyright 2025 The Sigstore Authors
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
	"context"
	"errors"
	"log/slog"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	pbs "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor-tiles/v2/internal/tessera"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/sigstore/rekor-tiles/v2/pkg/types/hashedrekord"
	"github.com/sigstore/sigstore/pkg/signature"
	ttessera "github.com/transparency-dev/tessera"
	"google.golang.org/genproto/googleapis/api/httpbody"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	duplicateEntryHeader = "x-log-index"
)

var _ Registrar = (*Server)(nil)

type Server struct {
	pb.UnimplementedRekorServer
	grpc_health_v1.UnimplementedHealthServer
	storage           tessera.Storage
	readOnly          bool
	algorithmRegistry *signature.AlgorithmRegistryConfig
	logID             []byte // Non-truncated digest of C2SP signed-note key ID
}

func NewServer(storage tessera.Storage, readOnly bool, algorithmRegistry *signature.AlgorithmRegistryConfig, logID []byte) *Server {
	if readOnly {
		return &Server{
			readOnly: readOnly,
			logID:    logID,
		}
	}
	return &Server{
		storage:           storage,
		algorithmRegistry: algorithmRegistry,
		logID:             logID,
	}
}

func (s *Server) CreateEntry(ctx context.Context, req *pb.CreateEntryRequest) (*pbs.TransparencyLogEntry, error) {
	if s.readOnly {
		slog.WarnContext(ctx, "rekor is in read-only mode, cannot create new entry")
		_ = grpc.SetHeader(ctx, metadata.Pairs(httpStatusCodeHeader, "405"))
		_ = grpc.SetHeader(ctx, metadata.Pairs(httpErrorMessageHeader, "This log has been frozen, please switch to the latest log."))
		return nil, status.Errorf(codes.Unimplemented, "log frozen")
	}
	var serialized []byte
	var err error
	var metricsCounter prometheus.Counter
	var kv *pbs.KindVersion
	switch req.GetSpec().(type) {
	case *pb.CreateEntryRequest_HashedRekordRequestV002:
		hr := req.GetHashedRekordRequestV002()
		entry, err := hashedrekord.ToLogEntry(hr, s.algorithmRegistry)
		if err != nil {
			slog.WarnContext(ctx, "failed validating hashedrekord request", "error", err.Error())
			return nil, status.Errorf(codes.InvalidArgument, "invalid hashedrekord request")
		}
		kv = &pbs.KindVersion{
			Kind:    entry.Kind,
			Version: entry.ApiVersion,
		}
		serialized, err = protojson.Marshal(entry)
		if err != nil {
			slog.WarnContext(ctx, "failed marshaling hashedrekord request", "error", err.Error())
			return nil, status.Errorf(codes.InvalidArgument, "invalid hashedrekord request")
		}
		metricsCounter = getMetrics().newHashedRekordEntries
	default:
		return nil, status.Errorf(codes.InvalidArgument, "invalid type, must be hashedrekord")
	}
	canonicalized, err := jsoncanonicalizer.Transform(serialized)
	if err != nil {
		slog.WarnContext(ctx, "failed canonicalizing request", "error", err.Error())
		return nil, status.Errorf(codes.InvalidArgument, "invalid entry")
	}
	entry := ttessera.NewEntry(canonicalized)
	tle, err := s.storage.Add(ctx, entry)
	if errors.Is(err, ttessera.ErrPushback) {
		return nil, status.Errorf(codes.Unavailable, "reached max pushback; retry")
	}
	if errors.Is(err, context.Canceled) {
		// Returns a 499 Client Closed Request
		return nil, status.Error(codes.Canceled, err.Error())
	}
	if dupErr, ok := errors.AsType[tessera.DuplicateError](err); ok {
		_ = grpc.SetHeader(ctx, metadata.Pairs(
			duplicateEntryHeader,
			strconv.FormatUint(dupErr.Index(), 10)))
		return nil, status.Error(codes.AlreadyExists, err.Error())
	}
	if errors.As(err, &tessera.InclusionProofVerificationError{}) {
		getMetrics().inclusionProofFailureCount.Inc()
	}
	if errors.Is(err, tessera.ErrTileReadPanic) {
		// Recovered off the request goroutine, so the gRPC panic handler
		// never sees it; count it and answer as that handler would.
		getMetrics().panicsTotal.Inc()
		return nil, status.Errorf(codes.Internal, "internal server error")
	}
	if err != nil {
		slog.WarnContext(ctx, "failed to integrate entry", "error", err.Error())
		return nil, status.Errorf(codes.Unknown, "failed to integrate entry")
	}
	// Set bundle's kind and version, which clients that do not persist the
	// canonicalized body will use to reconstruct the entry leaf hash
	tle.KindVersion = kv
	// Set log ID, to be used by clients to look up the corresponding instance
	// in a trust root. Will be removed in the future, as clients should use
	// the checkpoint's key ID as a unique log identifier.
	tle.LogId = &v1.LogId{KeyId: s.logID}

	_ = grpc.SetHeader(ctx, metadata.Pairs(httpStatusCodeHeader, "201"))
	metricsCounter.Inc()
	return tle, nil
}

func (s *Server) GetTile(context.Context, *pb.TileRequest) (*httpbody.HttpBody, error) {
	return nil, status.Errorf(codes.Unimplemented, "method GetTile not implemented")
}
func (s *Server) GetEntryBundle(context.Context, *pb.EntryBundleRequest) (*httpbody.HttpBody, error) {
	return nil, status.Errorf(codes.Unimplemented, "method GetEntryBundle not implemented")
}
func (s *Server) GetCheckpoint(context.Context, *emptypb.Empty) (*httpbody.HttpBody, error) {
	return nil, status.Errorf(codes.Unimplemented, "method GetCheckpoint not implemented")
}

// Check implements the Healthcheck protocol to report the health of the service.
// See https://grpc-ecosystem.github.io/grpc-gateway/docs/operations/health_check/.
func (s Server) Check(_ context.Context, _ *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}

// RegisterGRPC registers the Rekor service with the gRPC server.
func (s *Server) RegisterGRPC(gs *grpc.Server) {
	pb.RegisterRekorServer(gs, s)
}

// RegisterHTTP registers the Rekor service HTTP handler from endpoint with the gateway mux.
func (s *Server) RegisterHTTP(ctx context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error {
	return pb.RegisterRekorHandlerFromEndpoint(ctx, mux, endpoint, opts)
}
