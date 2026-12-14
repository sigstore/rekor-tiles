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

package tessera

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/sync/singleflight"
)

// RecommendedTileCacheSize is the recommended number of hashed tiles to keep
// for building inclusion proofs. A full hashed tile is one 16 KiB buffer (510 node hashes),
// so this is about 8 MiB at most.
//
// For entries being added, proofs are built at the checkpoint that just
// published them, so the working set is the level-0 tiles they span (one per
// 256 entries) plus the few upper-level tiles above them: about 474 tiles for
// a 120,000-entry checkpoint in BenchmarkTileCacheMovingTree, which 512 holds.
// A checkpoint that needs more tiles than the cache holds evicts them before
// every request has used them, and reads climb steeply: at 256 tiles, that
// replay went from 0.004 to 0.47 reads per entry. Proofs for duplicates
// (AddOrGet) can touch old tiles anywhere in the log; those share the cache
// and can push out hot tiles.
const RecommendedTileCacheSize = 512

// A shared read is tried up to tileReadAttempts times, each attempt bounded
// by tileReadTimeout, with a backoff of tileReadRetryDelay, doubling, between
// them. Every request waiting on the read gets its result, so one transient
// error or stalled connection would otherwise fail all of them, where
// separate reads would have failed one. The read doesn't inherit any one
// request's deadline, so it needs its own.
const (
	tileReadAttempts   = 3
	tileReadTimeout    = 5 * time.Second
	tileReadRetryDelay = 25 * time.Millisecond
)

type tileKey struct {
	level, index uint64
	p            uint8
}

// hashedTile holds every node hash within one tile in a single buffer: the
// tile's leaf row as stored, then the hashes of the complete subtrees of each
// height above it, up to layout.TileHeight-1. (The tile's root belongs to the
// tile above.) One buffer instead of a slice per hash keeps a full tile at 16
// KiB in two allocations, and doesn't pin the buffer the tile was read into.
// The hashes are shared between requests and must not be modified.
type hashedTile struct {
	buf []byte
	// start[k] is the index, in hashes, of the first node at height k within
	// buf; height k holds start[k+1]-start[k] nodes. Heights at or above
	// heights are empty.
	start   [layout.TileHeight + 1]uint64
	heights uint
}

// newHashedTile parses and hashes a tile read for partial width p (0 for a
// full tile). The tile must hold at least the width asked for, and at most a
// full tile, so a truncated read is rejected rather than cached.
func newHashedTile(raw []byte, p uint8) (*hashedTile, error) {
	if len(raw)%sha256.Size != 0 {
		return nil, fmt.Errorf("parsing tile: %d bytes is not a multiple of %d", len(raw), sha256.Size)
	}
	want := layout.TileWidth
	if p > 0 {
		want = int(p)
	}
	if n := len(raw) / sha256.Size; n < want || n > layout.TileWidth {
		return nil, fmt.Errorf("tile has %d hashes, want %d to %d", n, want, layout.TileWidth)
	}
	t := &hashedTile{}
	var total uint64
	for w := uint64(len(raw)) / sha256.Size; ; w /= 2 {
		t.start[t.heights] = total
		total += w
		t.heights++
		if w <= 1 || t.heights == layout.TileHeight {
			break
		}
	}
	for k := t.heights; k <= layout.TileHeight; k++ {
		t.start[k] = total
	}
	t.buf = make([]byte, total*sha256.Size)
	copy(t.buf, raw)
	// RFC 6962 interior node: SHA-256(0x01 || left || right), written in place.
	var in [1 + 2*sha256.Size]byte
	in[0] = rfc6962.RFC6962NodeHashPrefix
	for k := uint(1); k < t.heights; k++ {
		below, at := t.start[k-1], t.start[k]
		for i := range t.start[k+1] - at {
			copy(in[1:], t.buf[(below+2*i)*sha256.Size:(below+2*i+2)*sha256.Size])
			h := sha256.Sum256(in[:])
			copy(t.buf[(at+i)*sha256.Size:], h[:])
		}
	}
	return t, nil
}

// node returns the hash of the node at height level and index within the
// tile, or false if the tile doesn't hold it. The returned slice's capacity is
// clipped so an append to it can't overwrite the next hash.
func (t *hashedTile) node(level uint, index uint64) ([]byte, bool) {
	if level >= t.heights || index >= t.start[level+1]-t.start[level] {
		return nil, false
	}
	o := (t.start[level] + index) * sha256.Size
	return t.buf[o : o+sha256.Size : o+sha256.Size], true
}

// tileCache builds inclusion proofs from tiles shared between CreateEntry
// requests.
//
// Every request waiting on the same checkpoint needs nearly the same tiles:
// the same upper-level tiles, and the few level-0 tiles the new entries
// landed in. Building a client.ProofBuilder per request reads each of those
// tiles from storage once per request, all at the moment the checkpoint is
// published, and rehashes up to 128 leaves for every proof node.
//
// tileCache reads each tile once (concurrent callers share the read), hashes
// its internal nodes once, and serves every proof node from memory. Caching by
// (level, index, partial width) is always safe: a full tile never changes, and
// a partial tile of width p is a prefix of every later version of that tile.
type tileCache struct {
	// ctx is the storage's lifetime. Shared reads run under it rather than
	// under any one request's context.
	ctx   context.Context
	fetch client.TileFetcherFunc
	cache *lru.Cache[tileKey, *hashedTile]
	group singleflight.Group
}

// ErrTileReadPanic is wrapped by the error returned to every request that was
// waiting on a shared tile read that panicked. The panic is logged once, with
// its stack, where it's recovered.
var ErrTileReadPanic = errors.New("panic")

func newTileCache(ctx context.Context, fetch client.TileFetcherFunc, size int) (*tileCache, error) {
	c, err := lru.New[tileKey, *hashedTile](size)
	if err != nil {
		return nil, fmt.Errorf("creating tile cache: %w", err)
	}
	return &tileCache{ctx: ctx, fetch: fetch, cache: c}, nil
}

func (t *tileCache) tile(ctx context.Context, level, index uint64, p uint8) (*hashedTile, error) {
	k := tileKey{level, index, p}
	if ht, ok := t.cache.Get(k); ok {
		return ht, nil
	}
	if err := ctx.Err(); err != nil {
		// Don't start a shared read nobody is waiting for.
		return nil, err
	}
	ch := t.group.DoChan(fmt.Sprintf("%d/%d/%d", level, index, p), func() (ht any, err error) {
		// DoChan runs this on its own goroutine, out of reach of the gRPC
		// panic recovery handler, and would crash the process on a panic.
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic reading tile", "level", level, "index", index, "p", p, "panic", r, "stack", debug.Stack())
				// The panic value is logged here, once, rather than
				// handed to every waiter.
				ht, err = nil, fmt.Errorf("reading tile level %d index %d p %d: %w", level, index, p, ErrTileReadPanic)
			}
		}()
		if ht, ok := t.cache.Get(k); ok {
			return ht, nil
		}
		raw, err := t.read(level, index, p)
		if err != nil {
			return nil, fmt.Errorf("reading tile level %d index %d p %d: %w", level, index, p, err)
		}
		hashed, err := newHashedTile(raw, p)
		if err != nil {
			return nil, fmt.Errorf("tile level %d index %d p %d: %w", level, index, p, err)
		}
		t.cache.Add(k, hashed)
		return hashed, nil
	})
	var v any
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		v = r.Val
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return v.(*hashedTile), nil
}

// read fetches a tile for a shared read, retrying failures. It runs under the
// storage's context rather than any one caller's: a cancelled request mustn't
// fail the others waiting on this tile.
func (t *tileCache) read(level, index uint64, p uint8) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(t.ctx, tileReadTimeout)
		raw, err := t.fetch(ctx, level, index, p)
		cancel()
		switch {
		case err == nil:
			return raw, nil
		case t.ctx.Err() != nil:
			return nil, errors.Join(t.ctx.Err(), err)
		case attempt == tileReadAttempts,
			// A missing tile won't appear by retrying: it's a partial tile
			// storage has replaced, and the caller needs a newer
			// checkpoint. (Not every driver reports it as os.ErrNotExist.)
			errors.Is(err, os.ErrNotExist),
			errors.Is(err, context.Canceled):
			return nil, err
		}
		select {
		case <-time.After(tileReadRetryDelay << (attempt - 1)):
		case <-t.ctx.Done():
			return nil, errors.Join(t.ctx.Err(), err)
		}
	}
}

// InclusionProof returns the inclusion proof for the leaf at index in the tree
// of the given size. It is equivalent to client.ProofBuilder.InclusionProof.
func (t *tileCache) InclusionProof(ctx context.Context, index, size uint64) ([][]byte, error) {
	nodes, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, fmt.Errorf("calculating inclusion proof node list: %w", err)
	}
	hashes := make([][]byte, 0, len(nodes.IDs))
	// Keep each tile for the whole proof: a proof can come back to a tile
	// after visiting another, and by then the LRU may have evicted it and
	// storage may have dropped a partial tile. A proof spans a few tiles.
	type proofTile struct {
		key tileKey
		ht  *hashedTile
	}
	tiles := make([]proofTile, 0, 8)
	for _, id := range nodes.IDs {
		tileLevel, tileIndex, nodeLevel, nodeIndex := layout.NodeCoordsToTileAddress(uint64(id.Level), id.Index)
		k := tileKey{tileLevel, tileIndex, layout.PartialTileSize(tileLevel, tileIndex, size)}
		var ht *hashedTile
		for _, pt := range tiles {
			if pt.key == k {
				ht = pt.ht
				break
			}
		}
		if ht == nil {
			if ht, err = t.tile(ctx, k.level, k.index, k.p); err != nil {
				return nil, err
			}
			tiles = append(tiles, proofTile{k, ht})
		}
		h, ok := ht.node(nodeLevel, nodeIndex)
		if !ok {
			return nil, fmt.Errorf("node level %d index %d not in tile level %d index %d", id.Level, id.Index, tileLevel, tileIndex)
		}
		hashes = append(hashes, h)
	}
	hashes, err = nodes.Rehash(hashes, rfc6962.DefaultHasher.HashChildren)
	if err != nil {
		return nil, fmt.Errorf("rehashing proof: %w", err)
	}
	// Rehash passes most hashes through as slices of the cached tiles, and
	// shortens the slice in place, leaving cached hashes past its end. Copy
	// into new slices so the caller owns the proof and can't change the cache.
	out := make([][]byte, len(hashes))
	buf := make([]byte, 0, len(hashes)*sha256.Size)
	for i, h := range hashes {
		buf = append(buf, h...)
		out[i] = buf[len(buf)-len(h) : len(buf) : len(buf)]
	}
	return out, nil
}

// Purge empties the cache. Call it when a proof fails verification: that
// should never happen, but if storage served a tile with a wrong hash, a full
// tile would otherwise stay cached and fail every proof that uses it.
func (t *tileCache) Purge() {
	t.cache.Purge()
}
