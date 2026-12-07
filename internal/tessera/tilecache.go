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
	"fmt"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/sync/singleflight"
)

// defaultTileCacheSize is the number of hashed tiles kept for building
// inclusion proofs. A full hashed tile holds 510 node hashes (about 16 KiB of
// hashes plus slice headers), so the default is roughly 30 MiB at most.
const defaultTileCacheSize = 1024

// tileReadTimeout bounds a tile read shared between requests. It doesn't
// inherit any one request's deadline, so it needs its own.
const tileReadTimeout = 30 * time.Second

type tileKey struct {
	level, index uint64
	p            uint8
}

// hashedTile holds every node hash within one tile: levels[0] is the tile's
// leaf row as stored, and levels[k] holds the hashes of the complete subtrees
// of height k above it, for k < layout.TileHeight. (The tile's root belongs to
// the tile above.) The hashes are shared between requests and must not be
// modified.
type hashedTile struct {
	levels [][][]byte
}

// newHashedTile parses and hashes a tile read for partial width p (0 for a
// full tile). The tile must hold at least the width asked for, and at most a
// full tile, so a truncated read is rejected rather than cached.
func newHashedTile(raw []byte, p uint8) (*hashedTile, error) {
	var t api.HashTile
	if err := t.UnmarshalText(raw); err != nil {
		return nil, fmt.Errorf("parsing tile: %w", err)
	}
	want := layout.TileWidth
	if p > 0 {
		want = int(p)
	}
	if n := len(t.Nodes); n < want || n > layout.TileWidth {
		return nil, fmt.Errorf("tile has %d hashes, want %d to %d", n, want, layout.TileWidth)
	}
	for i, h := range t.Nodes {
		// Clip capacity so an append to a returned hash can't overwrite
		// the next one in the shared buffer.
		t.Nodes[i] = h[:len(h):len(h)]
	}
	levels := make([][][]byte, 1, layout.TileHeight)
	levels[0] = t.Nodes
	for cur := t.Nodes; len(cur) > 1 && len(levels) < layout.TileHeight; {
		next := make([][]byte, len(cur)/2)
		for i := range next {
			next[i] = rfc6962.DefaultHasher.HashChildren(cur[2*i], cur[2*i+1])
		}
		levels = append(levels, next)
		cur = next
	}
	return &hashedTile{levels: levels}, nil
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
				ht, err = nil, fmt.Errorf("reading tile level %d index %d p %d: panic: %v", level, index, p, r)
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
		if nodeLevel >= uint(len(ht.levels)) || nodeIndex >= uint64(len(ht.levels[nodeLevel])) {
			return nil, fmt.Errorf("node level %d index %d not in tile level %d index %d", id.Level, id.Index, tileLevel, tileIndex)
		}
		hashes = append(hashes, ht.levels[nodeLevel][nodeIndex])
	}
	hashes, err = nodes.Rehash(hashes, rfc6962.DefaultHasher.HashChildren)
	if err != nil {
		return nil, fmt.Errorf("rehashing proof: %w", err)
	}
	return hashes, nil
}
