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
	"runtime/debug"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/sync/singleflight"
)

// defaultTileCacheSize is the number of hashed tiles kept for building
// inclusion proofs. A full hashed tile is one 16 KiB buffer (510 node hashes),
// so the default is about 8 MiB at most.
//
// Proofs are only built for entries the newest checkpoint just added, so the
// working set is the level-0 tiles they span (one per 256 entries) plus one
// path of tiles above them. 512 tiles covers checkpoints of up to about 120,000
// entries; past that, tiles are evicted before every request has used them and
// reads climb steeply.
const defaultTileCacheSize = 512

// tileReadTimeout bounds a tile read shared between requests. It doesn't
// inherit any one request's deadline, so it needs its own.
const tileReadTimeout = 30 * time.Second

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
				ht, err = nil, fmt.Errorf("reading tile level %d index %d p %d: %w: %v", level, index, p, ErrTileReadPanic, r)
			}
		}()
		if ht, ok := t.cache.Get(k); ok {
			return ht, nil
		}
		// The read is shared, so it doesn't use any one caller's context: a
		// cancelled request mustn't fail the others waiting on this tile.
		rctx, cancel := context.WithTimeout(t.ctx, tileReadTimeout)
		defer cancel()
		raw, err := t.fetch(rctx, level, index, p)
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

// InclusionProof returns the inclusion proof for the leaf at index in the tree
// of the given size. It is equivalent to client.ProofBuilder.InclusionProof.
func (t *tileCache) InclusionProof(ctx context.Context, index, size uint64) ([][]byte, error) {
	nodes, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, fmt.Errorf("calculating inclusion proof node list: %w", err)
	}
	hashes := make([][]byte, 0, len(nodes.IDs))
	// Consecutive nodes usually fall in the same tile; look each tile up once
	// rather than taking the LRU's lock for every node.
	var (
		lastKey tileKey
		ht      *hashedTile
	)
	for _, id := range nodes.IDs {
		tileLevel, tileIndex, nodeLevel, nodeIndex := layout.NodeCoordsToTileAddress(uint64(id.Level), id.Index)
		if k := (tileKey{tileLevel, tileIndex, layout.PartialTileSize(tileLevel, tileIndex, size)}); ht == nil || k != lastKey {
			if ht, err = t.tile(ctx, k.level, k.index, k.p); err != nil {
				return nil, err
			}
			lastKey = k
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
	return hashes, nil
}
