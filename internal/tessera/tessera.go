//
// Copyright 2025 The Sigstore Authors.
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

package tessera

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	rekor_pb "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor-tiles/v2/internal/safeint"
	"github.com/sigstore/rekor-tiles/v2/pkg/note"
	"github.com/sigstore/sigstore/pkg/signature"
	logformat "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/client"
)

const (
	DefaultBatchMaxSize           = tessera.DefaultBatchMaxSize
	DefaultBatchMaxAge            = tessera.DefaultBatchMaxAge
	DefaultCheckpointInterval     = tessera.DefaultCheckpointInterval
	DefaultPushbackMaxOutstanding = tessera.DefaultPushbackMaxOutstanding
	// DefaultAntispamInMemorySize is smaller than tessera.DefaultAntispamInMemorySize (256Ki)
	// to bound per-instance memory while remaining above PushbackThreshold * frontends.
	DefaultAntispamInMemorySize = 40000
)

type DuplicateError struct {
	index uint64
}

func (e DuplicateError) Error() string {
	return fmt.Sprintf("an equivalent entry already exists in the transparency log with index %d", e.index)
}

func (e DuplicateError) Index() uint64 {
	return e.index
}

type InclusionProofVerificationError struct {
	index uint64
	err   error
}

func (e InclusionProofVerificationError) Error() string {
	return fmt.Sprintf("verifying inclusion proof for index %d: %v", e.index, e.err)
}

func (e InclusionProofVerificationError) Unwrap() error {
	return e.err
}

// Storage provides the functions to add entries to a Tessera log.
type Storage interface {
	Add(ctx context.Context, entry *tessera.Entry) (*rekor_pb.TransparencyLogEntry, error)
	AddOrGet(ctx context.Context, entry *tessera.Entry) (*rekor_pb.TransparencyLogEntry, bool, error)
	ReadTile(ctx context.Context, level, index uint64, p uint8) ([]byte, error)
}

type storage struct {
	origin           string
	awaiter          *tessera.PublicationAwaiter
	addFn            tessera.AddFn
	readTileFn       client.TileFetcherFunc
	readCheckpointFn client.CheckpointFetcherFunc
	proofs           *tileCache
}

// NewAppendOptions initializes the Tessera append options with a checkpoint signer, which is the only non-optional append option.
func NewAppendOptions(ctx context.Context, origin string, signer signature.Signer) (*tessera.AppendOptions, error) {
	opts := tessera.NewAppendOptions()
	noteSigner, err := note.NewNoteSigner(ctx, origin, signer)
	if err != nil {
		return nil, fmt.Errorf("getting note signer: %w", err)
	}
	opts = opts.WithCheckpointSigner(noteSigner)
	return opts, nil
}

// WithLifecycleOptions accepts an initialized AppendOptions and adds batching, checkpoint, and pushback options to it.
// It returns the mutated options object for readability.
func WithLifecycleOptions(opts *tessera.AppendOptions, batchMaxSize uint, baxMaxAge time.Duration, checkpointInterval time.Duration, pushback uint) *tessera.AppendOptions {
	opts = opts.WithBatching(batchMaxSize, baxMaxAge)
	opts = opts.WithCheckpointInterval(checkpointInterval)
	opts = opts.WithPushback(pushback)
	return opts
}

// WithAntispamOptions accepts an initialized AppendOptions and adds antispam options to it.
// If inMemoryLRUSize is 0, DefaultAntispamInMemorySize is used. Accepts an optional persistent
// antispam provider. If nil, antispam does not persist between server restarts. Returns the
// mutated options object for readability.
func WithAntispamOptions(opts *tessera.AppendOptions, inMemoryLRUSize uint, as tessera.Antispam) *tessera.AppendOptions {
	if inMemoryLRUSize == 0 {
		inMemoryLRUSize = DefaultAntispamInMemorySize
	}
	opts = opts.WithAntispam(inMemoryLRUSize, as)
	return opts
}

func WithWitnessing(opts *tessera.AppendOptions, witnessPolicy []byte) (*tessera.AppendOptions, error) {
	wg, err := tessera.NewWitnessGroupFromPolicy(witnessPolicy)
	if err != nil {
		return nil, fmt.Errorf("creating witness group from policy: %w", err)
	}
	// Don't block if witnesses are unavailable.
	wOpts := &tessera.WitnessOptions{FailOpen: true}
	opts.WithWitnesses(wg, wOpts)
	return opts, nil
}

// NewStorage creates a Tessera storage object for the provided driver and signer.
// tileCacheSize is the number of hashed tiles to cache for building inclusion
// proofs; 0 builds each proof from storage, and RecommendedTileCacheSize is
// the recommended size otherwise.
// Returns the storage object and a function that must be called when shutting down the server.
func NewStorage(ctx context.Context, origin string, driver tessera.Driver, appendOptions *tessera.AppendOptions, tileCacheSize int) (Storage, func(context.Context) error, error) {
	if tileCacheSize < 0 {
		return nil, nil, fmt.Errorf("tile cache size must not be negative, got %d", tileCacheSize)
	}
	appender, shutdown, reader, err := tessera.NewAppender(ctx, driver, appendOptions)
	if err != nil {
		return nil, nil, fmt.Errorf("getting tessera appender: %w", err)
	}
	var proofs *tileCache
	if tileCacheSize > 0 {
		if proofs, err = newTileCache(ctx, reader.ReadTile, tileCacheSize); err != nil {
			return nil, nil, errors.Join(err, shutdown(ctx))
		}
	}
	slog.Info("starting Tessera sequencer")
	awaiter := tessera.NewPublicationAwaiter(ctx, reader.ReadCheckpoint, 1*time.Second)
	return &storage{
		origin:           origin,
		awaiter:          awaiter,
		addFn:            appender.Add,
		readTileFn:       reader.ReadTile,
		readCheckpointFn: reader.ReadCheckpoint,
		proofs:           proofs,
	}, shutdown, nil
}

// Add adds a Tessera entry to the log, waits for it to be sequenced into the log,
// and returns the log index and inclusion proof as a TransparencyLogEntry object.
func (s *storage) Add(ctx context.Context, entry *tessera.Entry) (*rekor_pb.TransparencyLogEntry, error) {
	tle, _, err := s.add(ctx, entry, false)
	return tle, err
}

// AddOrGet adds a Tessera entry to the log or, if deduplicated by antispam,
// builds and verifies an inclusion proof for the existing log index.
// The boolean return value reports whether the entry was a duplicate.
func (s *storage) AddOrGet(ctx context.Context, entry *tessera.Entry) (*rekor_pb.TransparencyLogEntry, bool, error) {
	return s.add(ctx, entry, true)
}

func (s *storage) add(ctx context.Context, entry *tessera.Entry, resolveDup bool) (*rekor_pb.TransparencyLogEntry, bool, error) {
	idx, dup, checkpointBody, err := s.addEntry(ctx, entry)
	if err != nil {
		return nil, false, fmt.Errorf("add entry: %w", err)
	}
	if dup && !resolveDup {
		return nil, false, DuplicateError{index: idx.U()}
	}
	inclusionProof, err := s.buildProof(ctx, idx, checkpointBody, entry.LeafHash())
	if err != nil && dup && s.readCheckpointFn != nil && ctx.Err() == nil {
		// A recovered panic isn't a stale tile, and retrying would hide it from
		// the caller's panic metric.
		if _, isVerifyErr := errors.AsType[InclusionProofVerificationError](err); !isVerifyErr && !errors.Is(err, ErrTileReadPanic) {
			// The cached checkpoint from PublicationAwaiter may reference a partial tile
			// that was since garbage-collected; retry once with a freshly fetched checkpoint.
			// TODO(https://github.com/sigstore/rekor-tiles/issues/1067)
			freshCP, cpErr := s.readCheckpointFn(ctx)
			if cpErr != nil {
				slog.WarnContext(ctx, "failed to read fresh checkpoint for inclusion proof retry", "index", idx.U(), "error", cpErr)
			} else if !bytes.Equal(freshCP, checkpointBody) {
				slog.WarnContext(ctx, "retrying inclusion proof with fresh checkpoint", "index", idx.U(), "error", err)
				inclusionProof, err = s.buildProof(ctx, idx, freshCP, entry.LeafHash())
			}
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("building inclusion proof: %w", err)
	}
	return &rekor_pb.TransparencyLogEntry{
		LogIndex:          idx.I(),
		InclusionProof:    inclusionProof,
		CanonicalizedBody: entry.Data(),
	}, dup, nil
}

// ReadTile looks up the tile at the given level, index within the level, and
// width of the tile if partial, and returns the raw bytes of the tile.
func (s *storage) ReadTile(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
	tile, err := s.readTileFn(ctx, level, index, p)
	if err != nil {
		return nil, fmt.Errorf("reading tile level %d index %d p %d: %w", level, index, p, err)
	}
	return tile, nil
}

func (s *storage) addEntry(ctx context.Context, entry *tessera.Entry) (*safeint.SafeInt64, bool, []byte, error) {
	idx, checkpointBody, err := s.awaiter.Await(ctx, s.addFn(ctx, entry))
	if err != nil {
		return nil, false, nil, fmt.Errorf("await: %w", err)
	}
	safeIdx, err := safeint.NewSafeInt64(idx.Index)
	if err != nil {
		return nil, false, nil, fmt.Errorf("invalid index: %w", err)
	}
	return safeIdx, idx.IsDup, checkpointBody, nil
}

func (s *storage) buildProof(ctx context.Context, idx *safeint.SafeInt64, signedCheckpoint, leafHash []byte) (*rekor_pb.InclusionProof, error) {
	checkpoint, err := unmarshalCheckpoint(signedCheckpoint)
	if err != nil {
		return nil, fmt.Errorf("unmarshalling checkpoint: %w", err)
	}
	inclusionProof, err := s.inclusionProof(ctx, idx.U(), checkpoint.Size)
	if err != nil {
		return nil, fmt.Errorf("generating inclusion proof: %w", err)
	}
	safeCheckpointSize, err := safeint.NewSafeInt64(checkpoint.Size)
	if err != nil {
		return nil, fmt.Errorf("invalid tree size: %d", checkpoint.Size)
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, idx.U(), safeCheckpointSize.U(), leafHash, inclusionProof, checkpoint.Hash); err != nil {
		if s.proofs != nil {
			s.proofs.Purge()
		}
		return nil, InclusionProofVerificationError{idx.U(), err}
	}
	return &rekor_pb.InclusionProof{
		LogIndex: idx.I(),
		RootHash: checkpoint.Hash,
		TreeSize: safeCheckpointSize.I(),
		Hashes:   inclusionProof,
		Checkpoint: &rekor_pb.Checkpoint{
			Envelope: string(signedCheckpoint),
		},
	}, nil
}

// inclusionProof builds the inclusion proof for index at size from the tile
// cache, or from storage if there's no cache.
func (s *storage) inclusionProof(ctx context.Context, index, size uint64) ([][]byte, error) {
	if s.proofs != nil {
		return s.proofs.InclusionProof(ctx, index, size)
	}
	proofBuilder, err := client.NewProofBuilder(ctx, size, s.ReadTile)
	if err != nil {
		return nil, fmt.Errorf("new proof builder: %w", err)
	}
	return proofBuilder.InclusionProof(ctx, index)
}

func unmarshalCheckpoint(checkpointBody []byte) (logformat.Checkpoint, error) {
	checkpoint := logformat.Checkpoint{}
	_, err := checkpoint.Unmarshal(checkpointBody)
	return checkpoint, err
}
