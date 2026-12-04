//
// Tencent is pleased to support the open source community by making trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package toolsearch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"trpc.group/trpc-go/trpc-agent-go/knowledge/vectorstore/inmemory"
	"trpc.group/trpc-go/trpc-agent-go/tool"
	"trpc.group/trpc-go/trpc-agent-go/tool/function"
)

type cacheCountingEmbedder struct {
	fakeEmbedder
	calls int
}

func (e *cacheCountingEmbedder) GetEmbeddingWithUsage(ctx context.Context, text string) ([]float64, map[string]any, error) {
	e.calls++
	return e.fakeEmbedder.GetEmbeddingWithUsage(ctx, text)
}

func TestComputeToolContentHash_ExactFormat(t *testing.T) {
	schema := &tool.Schema{
		Type: "object",
		Properties: map[string]*tool.Schema{
			"city": {Type: "string", Description: "Target city"},
		},
	}
	tl := function.NewFunctionTool(
		func(ctx context.Context, in struct{}) (string, error) { return "", nil },
		function.WithName("get_weather"),
		function.WithDescription("Get weather forecast"),
		function.WithInputSchema(schema),
	)

	schemaJSON, err := json.Marshal(tl.Declaration().InputSchema)
	require.NoError(t, err)
	expectedRaw := "get_weather\x00Get weather forecast\x00" + string(schemaJSON)
	expectedSum := sha256.Sum256([]byte(expectedRaw))
	expectedHex := hex.EncodeToString(expectedSum[:])

	actual := ComputeToolContentHash(tl)
	assert.Equal(t, expectedHex, actual)
	assert.Empty(t, ComputeToolContentHash(nil))
	assert.Empty(t, ComputeDeclarationContentHash(nil))
}

func TestEmbeddingCache_SkipsReEmbeddingAcrossRestarts(t *testing.T) {
	weather := newTestTool("get_weather", "weather forecast")
	timeTool := newTestTool("get_time", "current time")

	emb := &cacheCountingEmbedder{
		fakeEmbedder: fakeEmbedder{vectors: map[string][]float64{
			"weather":            {1, 0, 0},
			toolToText(weather):  {1, 0, 0},
			toolToText(timeTool): {0, 1, 0},
		}},
	}
	sharedCache := NewEmbeddingCache()

	// First startup / index pass embeds both tools + 1 query = 3 embedder calls.
	k1, err := NewSemanticToolIndex(emb, WithVectorStore(inmemory.New()), WithEmbeddingCache(sharedCache))
	require.NoError(t, err)
	p1 := New(nil,
		WithSemanticToolIndex(k1),
		WithToolboxes([]Toolbox{{
			Name:  "utility",
			Tools: []tool.Tool{weather, timeTool},
		}}),
	)
	ctx, _ := ctxWithInvocation()
	res1 := callSearch(t, ctx, p1, toolSearchInput{Queries: []string{"weather"}, MaxResults: 1})
	require.Len(t, res1.Tools, 1)
	assert.Equal(t, "get_weather", res1.Tools[0].Name)
	assert.Equal(t, 3, emb.calls, "first run embeds 2 tools + 1 query")

	// Second startup with a fresh SemanticToolIndex sharing the EmbeddingCache
	// skips re-embedding the 2 unchanged tools and only embeds the query (1 call).
	k2, err := NewSemanticToolIndex(emb, WithVectorStore(inmemory.New()), WithEmbeddingCache(sharedCache))
	require.NoError(t, err)
	p2 := New(nil,
		WithSemanticToolIndex(k2),
		WithToolboxes([]Toolbox{{
			Name:  "utility",
			Tools: []tool.Tool{weather, timeTool},
		}}),
	)
	res2 := callSearch(t, ctx, p2, toolSearchInput{Queries: []string{"weather"}, MaxResults: 1})
	require.Len(t, res2.Tools, 1)
	assert.Equal(t, "get_weather", res2.Tools[0].Name)
	assert.Equal(t, 4, emb.calls, "second run must reuse cached tool vectors and only embed the query")

	hits, misses, entries := sharedCache.Stats()
	assert.Equal(t, int64(2), hits)
	assert.Equal(t, int64(2), misses)
	assert.Equal(t, 2, entries)
	assert.True(t, sharedCache.IsUnchanged("get_weather", ComputeToolContentHash(weather)))
}

func TestEmbeddingCache_ZeroValueStructUsable(t *testing.T) {
	// A zero-value cache (no constructor) must be usable: Store initializes
	// its maps lazily instead of panicking on a nil map.
	var cache EmbeddingCache
	cache.Store("get_weather", ComputeToolContentHash(newTestTool("get_weather", "weather forecast")), []float64{1, 0, 0})
	vec, ok := cache.Lookup(ComputeToolContentHash(newTestTool("get_weather", "weather forecast")))
	require.True(t, ok, "zero-value cache must serve what Store wrote")
	require.Equal(t, []float64{1, 0, 0}, vec)
	assert.True(t, cache.IsUnchanged("get_weather", ComputeToolContentHash(newTestTool("get_weather", "weather forecast"))))
	assert.Equal(t, 1, cache.Len())
}
