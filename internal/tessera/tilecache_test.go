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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
)

// testLog serves tiles for the first size leaves of a deterministic tree, the
// way tessera stores them: tile (L, I, p) holds the hashes of nodes at tree
// level 8L with indices [256I, 256I+w), where w is p, or 256 when p is 0.
type testLog struct {
	leaves [][]byte
	reads  atomic.Int64
}

func newTestLog(n int) *testLog {
	l := &testLog{}
	for i := range n {
		l.leaves = append(l.leaves, rfc6962.DefaultHasher.HashLeaf(fmt.Appendf(nil, "leaf %d", i)))
	}
	return l
}

func (l *testLog) node(level, index uint64) []byte {
	rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	r := rf.NewEmptyRange(0)
	for _, h := range l.leaves[index<<level : (index+1)<<level] {
		if err := r.Append(h, nil); err != nil {
			panic(err)
		}
	}
	root, err := r.GetRootHash(nil)
	if err != nil {
		panic(err)
	}
	return root
}

func (l *testLog) ReadTile(_ context.Context, level, index uint64, p uint8) ([]byte, error) {
	l.reads.Add(1)
	w := uint64(p)
	if w == 0 {
		w = layout.TileWidth
	}
	var b bytes.Buffer
	for i := range w {
		nodeIndex := index*layout.TileWidth + i
		if (nodeIndex+1)<<(8*level) > uint64(len(l.leaves)) {
			return nil, fmt.Errorf("tile %d/%d.p/%d extends beyond the tree", level, index, p)
		}
		b.Write(l.node(8*level, nodeIndex))
	}
	return b.Bytes(), nil
}

func TestTileCacheInclusionProof(t *testing.T) {
	ctx := context.Background()
	const maxSize = 70000 // past 65,536 leaves, where the first level-2 tile appears
	tl := newTestLog(maxSize)
	ref := testonly.New(rfc6962.DefaultHasher)
	for _, h := range tl.leaves {
		ref.Append(h)
	}

	sizes := []uint64{1, 2, 3, 255, 256, 257, 511, 512, 65535, 65536, 65537, maxSize}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		sizes = append(sizes, 1+rng.Uint64N(maxSize))
	}
	tc, err := newTileCache(context.Background(), tl.ReadTile, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range sizes {
		indices := []uint64{0, size - 1, size / 2, rng.Uint64N(size)}
		pb, err := client.NewProofBuilder(ctx, size, tl.ReadTile)
		if err != nil {
			t.Fatal(err)
		}
		for _, idx := range indices {
			got, err := tc.InclusionProof(ctx, idx, size)
			if err != nil {
				t.Fatalf("size %d index %d: %v", size, idx, err)
			}
			want, err := ref.InclusionProof(idx, size)
			if err != nil {
				t.Fatal(err)
			}
			if !equalHashes(got, want) {
				t.Fatalf("size %d index %d: proof differs from reference tree", size, idx)
			}
			fromBuilder, err := pb.InclusionProof(ctx, idx)
			if err != nil {
				t.Fatal(err)
			}
			if !equalHashes(got, fromBuilder) {
				t.Fatalf("size %d index %d: proof differs from client.ProofBuilder", size, idx)
			}
			if err := proof.VerifyInclusion(rfc6962.DefaultHasher, idx, size, tl.leaves[idx], got, ref.HashAt(size)); err != nil {
				t.Fatalf("size %d index %d: %v", size, idx, err)
			}
		}
	}
}

func TestTileCacheSharesReads(t *testing.T) {
	ctx := context.Background()
	const size = 3000
	tl := newTestLog(size)
	tc, err := newTileCache(context.Background(), tl.ReadTile, 64)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range uint64(size) {
		wg.Go(func() {
			if _, err := tc.InclusionProof(ctx, i, size); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	// The tree has 12 level-0 tiles (11 full, one partial) and one partial
	// level-1 tile holding the 11 level-8 nodes. Each should be read once.
	if r := tl.reads.Load(); r != 13 {
		t.Errorf("%d proofs did %d tile reads, want 13", size, r)
	}
}

func TestTileCacheDoesNotCacheErrors(t *testing.T) {
	ctx := context.Background()
	tl := newTestLog(512)
	var fail atomic.Bool
	fail.Store(true)
	tc, err := newTileCache(ctx, func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		if fail.Load() {
			return nil, fmt.Errorf("transient")
		}
		return tl.ReadTile(ctx, level, index, p)
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.InclusionProof(ctx, 3, 300); err == nil {
		t.Fatal("expected an error")
	}
	fail.Store(false)
	if _, err := tc.InclusionProof(ctx, 3, 300); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

func TestTileCacheCancelledCallerStopsWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl := newTestLog(512)
		release := make(chan struct{})
		var started sync.Once
		reading := make(chan struct{})
		var reads atomic.Int64
		sharedReadCancelled := make(chan error, 2)
		tc, err := newTileCache(context.Background(), func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
			reads.Add(1)
			started.Do(func() { close(reading) })
			select {
			case <-release:
			case <-ctx.Done():
				sharedReadCancelled <- ctx.Err()
				return nil, ctx.Err()
			}
			return tl.ReadTile(ctx, level, index, p)
		}, 64)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-reading; cancel() }()
		if _, err := tc.InclusionProof(ctx, 3, 300); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller: got %v, want context.Canceled", err)
		}

		// A second caller arrives after the first gave up. It must share the
		// read that's still running rather than start another one.
		other := make(chan error, 1)
		go func() {
			_, err := tc.InclusionProof(context.Background(), 3, 300)
			other <- err
		}()
		// Release the read only once the second caller is blocked on it.
		synctest.Wait()
		if r := reads.Load(); r != 1 {
			t.Fatalf("second caller started its own read: %d reads in flight, want 1", r)
		}
		close(release)
		if err := <-other; err != nil {
			t.Fatalf("other caller: %v", err)
		}
		select {
		case err := <-sharedReadCancelled:
			t.Fatalf("shared read was cancelled with its first caller: %v", err)
		default:
		}
		// Index 3 of a 300-leaf tree needs tile 0/0 (full) and tile 0/1.p/44.
		if r := reads.Load(); r != 2 {
			t.Errorf("did %d tile reads, want 2", r)
		}
	})
}

func TestTileCacheCancelledCallerDoesNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		read := make(chan struct{}, 1)
		tc, err := newTileCache(context.Background(), func(context.Context, uint64, uint64, uint8) ([]byte, error) {
			read <- struct{}{}
			return nil, errors.New("unexpected read")
		}, 64)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := tc.InclusionProof(ctx, 3, 300); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
		// A shared read would run on its own goroutine; let it run.
		synctest.Wait()
		select {
		case <-read:
			t.Error("started a tile read for a caller that was already cancelled")
		default:
		}
	})
}

func TestTileCacheRejectsShortTiles(t *testing.T) {
	ctx := context.Background()
	tl := newTestLog(512)
	var truncate atomic.Bool
	truncate.Store(true)
	tc, err := newTileCache(ctx, func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		raw, err := tl.ReadTile(ctx, level, index, p)
		if err == nil && truncate.Load() {
			raw = raw[:32]
		}
		return raw, err
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.InclusionProof(ctx, 3, 300); err == nil || errors.Is(err, ErrTileReadPanic) {
		t.Fatalf("got %v, want an error for a truncated tile", err)
	}
	truncate.Store(false)
	if _, err := tc.InclusionProof(ctx, 3, 300); err != nil {
		t.Fatalf("truncated tile was cached: %v", err)
	}
}

func TestTileCacheRejectsOversizedTiles(t *testing.T) {
	ctx := context.Background()
	tl := newTestLog(512)
	tc, err := newTileCache(ctx, func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		raw, err := tl.ReadTile(ctx, level, index, p)
		return append(raw, make([]byte, layout.TileWidth*32)...), err
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.InclusionProof(ctx, 3, 300); err == nil || errors.Is(err, ErrTileReadPanic) {
		t.Fatalf("got %v, want an error for an oversized tile", err)
	}
}

func TestTileCacheAcceptsFullTileForPartial(t *testing.T) {
	// A driver may serve the full tile once a partial one is gone.
	ctx := context.Background()
	tl := newTestLog(512)
	tc, err := newTileCache(ctx, func(ctx context.Context, level, index uint64, _ uint8) ([]byte, error) {
		return tl.ReadTile(ctx, level, index, 0)
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	ref := testonly.New(rfc6962.DefaultHasher)
	for _, h := range tl.leaves[:300] {
		ref.Append(h)
	}
	got, err := tc.InclusionProof(ctx, 3, 300)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ref.InclusionProof(3, 300)
	if err != nil {
		t.Fatal(err)
	}
	if !equalHashes(got, want) {
		t.Fatal("proof differs from reference tree")
	}
}

func TestTileCacheRecoversFetchPanic(t *testing.T) {
	tc, err := newTileCache(context.Background(), func(context.Context, uint64, uint64, uint8) ([]byte, error) {
		panic("boom")
	}, 64)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tc.InclusionProof(context.Background(), 3, 300)
	if !errors.Is(err, ErrTileReadPanic) {
		t.Fatalf("got error %v, want one wrapping ErrTileReadPanic", err)
	}
	// The panic value is logged once, where it's recovered, not handed to
	// every waiter.
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("error %q carries the panic value", err)
	}
}

// TestHashedTileNodes checks every node of a level-0 tile of every width
// against hashes computed straight from the leaves.
func TestHashedTileNodes(t *testing.T) {
	tl := newTestLog(layout.TileWidth)
	for w := 1; w <= layout.TileWidth; w++ {
		p := uint8(w) // 256 wraps to 0, a full tile
		raw, err := tl.ReadTile(context.Background(), 0, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		ht, err := newHashedTile(raw, p)
		if err != nil {
			t.Fatalf("width %d: %v", w, err)
		}
		for level := range uint(layout.TileHeight) {
			for i := range uint64(layout.TileWidth) {
				got, ok := ht.node(level, i)
				// A node is in the tile if its whole subtree lies within
				// the first w leaves.
				if want := (i+1)<<level <= uint64(w); ok != want {
					t.Fatalf("width %d: node(%d, %d) present = %v, want %v", w, level, i, ok, want)
				}
				if ok && !bytes.Equal(got, tl.node(uint64(level), i)) {
					t.Fatalf("width %d: node(%d, %d) has the wrong hash", w, level, i)
				}
			}
		}
	}
}

func TestTileCacheProofsAreCallerOwned(t *testing.T) {
	ctx := context.Background()
	tl := newTestLog(512)
	tc, err := newTileCache(ctx, tl.ReadTile, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Index 0 at size 7 has a proof Rehash shortens; size 512 doesn't.
	for _, c := range []struct{ index, size uint64 }{{0, 512}, {0, 7}} {
		got, err := tc.InclusionProof(ctx, c.index, c.size)
		if err != nil {
			t.Fatal(err)
		}
		// Appending to a hash must not run into the next one.
		for i, h := range got {
			if cap(h) != len(h) {
				t.Fatalf("hash %d has capacity %d, length %d", i, cap(h), len(h))
			}
		}
		// Overwrite every byte in place, including any slots past the end
		// of the proof.
		for _, h := range got[:cap(got)] {
			for i := range h {
				h[i] ^= 0xff
			}
		}
	}
	for _, c := range []struct{ index, size uint64 }{{0, 512}, {1, 512}, {2, 512}, {0, 7}, {1, 7}, {4, 7}} {
		got, err := tc.InclusionProof(ctx, c.index, c.size)
		if err != nil {
			t.Fatal(err)
		}
		want, err := (&testLogRef{tl}).proof(c.index, c.size)
		if err != nil {
			t.Fatal(err)
		}
		if !equalHashes(got, want) {
			t.Fatalf("index %d size %d: changing a returned proof changed the cache", c.index, c.size)
		}
	}
}

func TestTileCacheRetriesFailedRead(t *testing.T) {
	for _, c := range []struct {
		name      string
		failures  int
		err       error
		wantReads int64
		wantErr   bool
	}{
		{"transient", 2, errors.New("connection reset"), 3, false},
		{"persistent", 5, errors.New("connection reset"), tileReadAttempts, true},
		{"missing", 5, fmt.Errorf("no tile: %w", os.ErrNotExist), 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tl := newTestLog(3)
				var reads atomic.Int64
				tc, err := newTileCache(context.Background(), func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
					if reads.Add(1) <= int64(c.failures) {
						return nil, c.err
					}
					return tl.ReadTile(ctx, level, index, p)
				}, 64)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tc.InclusionProof(context.Background(), 2, 3)
				if (err != nil) != c.wantErr {
					t.Fatalf("got error %v, want error %v", err, c.wantErr)
				}
				if r := reads.Load(); r != c.wantReads {
					t.Errorf("did %d reads, want %d", r, c.wantReads)
				}
			})
		})
	}
}

func TestTileCacheKeepsTilesForWholeProof(t *testing.T) {
	// This proof visits tile 1/2.p/255, then 0/767.p/255, then 1/2.p/255
	// again. With room for one tile, the LRU evicts the first before it's
	// needed again; the proof must not read it twice.
	const index, size = 195584, 196607
	seen := map[tileKey]int{}
	tc, err := newTileCache(context.Background(), func(_ context.Context, level, index uint64, p uint8) ([]byte, error) {
		seen[tileKey{level, index, p}]++
		w := int(p)
		if w == 0 {
			w = layout.TileWidth
		}
		return make([]byte, w*32), nil
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.InclusionProof(context.Background(), index, size); err != nil {
		t.Fatal(err)
	}
	if n := seen[tileKey{1, 2, 255}]; n != 1 {
		t.Errorf("read tile 1/2.p/255 %d times, want 1", n)
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("read tile %v %d times, want 1", k, n)
		}
	}
}

// TestTileCacheRetriesStalledRead checks that each attempt of a shared read
// has its own timeout, so one stalled connection is retried rather than
// failing everyone waiting on the read.
func TestTileCacheRetriesStalledRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tl := newTestLog(3)
		var reads atomic.Int64
		tc, err := newTileCache(context.Background(), func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
			if reads.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return tl.ReadTile(ctx, level, index, p)
		}, 64)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := tc.InclusionProof(context.Background(), 2, 3); err != nil {
			t.Fatal(err)
		}
		if d, want := time.Since(start), tileReadTimeout+tileReadRetryDelay; d != want {
			t.Errorf("took %v, want %v", d, want)
		}
	})
}

type testLogRef struct{ tl *testLog }

func (r *testLogRef) proof(index, size uint64) ([][]byte, error) {
	ref := testonly.New(rfc6962.DefaultHasher)
	for _, h := range r.tl.leaves[:size] {
		ref.Append(h)
	}
	return ref.InclusionProof(index, size)
}

func equalHashes(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func BenchmarkInclusionProof(b *testing.B) {
	ctx := context.Background()
	const size = 70000
	tl := newTestLog(size)
	raw := map[tileKey][]byte{}
	var mu sync.Mutex
	// Serve pre-rendered tiles so the benchmark measures proof building only.
	fetch := func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		k := tileKey{level, index, p}
		if t, ok := raw[k]; ok {
			return t, nil
		}
		t, err := tl.ReadTile(ctx, level, index, p)
		raw[k] = t
		return t, err
	}
	// Render every tile up front so neither sub-benchmark pays for it. All
	// indices in one level-0 tile need the same set of tiles.
	for i := uint64(0); i < size; i += layout.TileWidth {
		pb, err := client.NewProofBuilder(ctx, size, fetch)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := pb.InclusionProof(ctx, i); err != nil {
			b.Fatal(err)
		}
	}
	// Both variants walk the same spread of indices, whatever b.N each
	// settles on: 40503 is coprime with size, so this visits every index in
	// a scattered order.
	index := func(i uint64) uint64 { return i * 40503 % size }
	b.Run("ProofBuilderPerRequest", func(b *testing.B) {
		for i := range b.N {
			pb, _ := client.NewProofBuilder(ctx, size, fetch)
			if _, err := pb.InclusionProof(ctx, index(uint64(i))); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("TileCache", func(b *testing.B) {
		tc, _ := newTileCache(ctx, fetch, RecommendedTileCacheSize)
		for i := range b.N {
			if _, err := tc.InclusionProof(ctx, index(uint64(i)), size); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("TileCacheParallel", func(b *testing.B) {
		tc, _ := newTileCache(ctx, fetch, RecommendedTileCacheSize)
		var n atomic.Uint64
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, err := tc.InclusionProof(ctx, index(n.Add(1)), size); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
}

// synthTile returns a tile of w random hashes, read the way the storage
// drivers read it (io.ReadAll), so the buffer's spare capacity is realistic.
func synthTile(w int) []byte {
	b := make([]byte, w*32)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	raw, _ := io.ReadAll(bytes.NewReader(b))
	return raw
}

func BenchmarkNewHashedTile(b *testing.B) {
	raw := synthTile(layout.TileWidth)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := newHashedTile(raw, 0); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTileCacheRetainedHeap fills a cache with full tiles and reports the
// heap they keep alive once garbage is collected.
func BenchmarkTileCacheRetainedHeap(b *testing.B) {
	for _, size := range []int{RecommendedTileCacheSize} {
		b.Run(fmt.Sprintf("tiles=%d", size), func(b *testing.B) {
			var perTile float64
			for b.Loop() {
				fetch := func(context.Context, uint64, uint64, uint8) ([]byte, error) {
					return synthTile(layout.TileWidth), nil
				}
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				tc, _ := newTileCache(context.Background(), fetch, size)
				for i := range size {
					if _, err := tc.tile(context.Background(), 0, uint64(i), 0); err != nil {
						b.Fatal(err)
					}
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				runtime.KeepAlive(tc)
				perTile = float64(after.HeapAlloc-before.HeapAlloc) / float64(size)
			}
			b.ReportMetric(perTile, "B/tile")
			b.ReportMetric(perTile*float64(size)/(1<<20), "MiB/cache")
		})
	}
}

// BenchmarkTileCacheMovingTree replays a growing log: each checkpoint adds
// batch entries, and a proof is built for every new entry at the new size, in
// random order to stand in for concurrent requests. It reports tile reads per
// entry, so a cache too small for the working set shows up as re-reads.
func BenchmarkTileCacheMovingTree(b *testing.B) {
	const checkpoints = 10
	for _, batch := range []uint64{6000, 120000} {
		for _, size := range []int{RecommendedTileCacheSize} {
			b.Run(fmt.Sprintf("batch=%d/tiles=%d", batch, size), func(b *testing.B) {
				var reads atomic.Int64
				fetch := func(_ context.Context, _, _ uint64, p uint8) ([]byte, error) {
					reads.Add(1)
					w := int(p)
					if w == 0 {
						w = layout.TileWidth
					}
					return make([]byte, w*32), nil
				}
				var entries uint64
				for b.Loop() {
					tc, _ := newTileCache(context.Background(), fetch, size)
					treeSize := uint64(10_000_000)
					for range checkpoints {
						next := treeSize + batch
						order := rand.Perm(int(batch))
						for _, o := range order {
							if _, err := tc.InclusionProof(context.Background(), treeSize+uint64(o), next); err != nil {
								b.Fatal(err)
							}
						}
						entries += batch
						treeSize = next
					}
				}
				b.ReportMetric(float64(reads.Load())/float64(entries), "reads/entry")
			})
		}
	}
}
