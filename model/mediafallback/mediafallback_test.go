//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2026 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//

package mediafallback

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"trpc.group/trpc-go/trpc-agent-go/model"
)

// scriptedModel rejects requests carrying any content type in rejects, the
// way a provider would, and records every request it receives.
type scriptedModel struct {
	mu       sync.Mutex
	rejects  map[model.ContentType]string // type -> error message
	syncErr  bool                         // reject from GenerateContent instead of the stream
	requests []*model.Request
}

func (s *scriptedModel) Info() model.Info { return model.Info{Name: "scripted"} }

func (s *scriptedModel) GenerateContent(_ context.Context, req *model.Request) (<-chan *model.Response, error) {
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.mu.Unlock()
	for t := range mediaTypes(req) {
		msg, ok := s.rejects[t]
		if !ok {
			continue
		}
		if s.syncErr {
			return nil, errors.New(msg)
		}
		ch := make(chan *model.Response, 2)
		ch <- &model.Response{Error: &model.ResponseError{Message: msg, Type: model.ErrorTypeAPIError}, Done: true}
		close(ch)
		return ch, nil
	}
	ch := make(chan *model.Response, 1)
	ch <- &model.Response{Choices: []model.Choice{{Message: model.NewAssistantMessage("ok")}}, Done: true}
	close(ch)
	return ch, nil
}

func (s *scriptedModel) sent(i int) *model.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[i]
}

func (s *scriptedModel) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func run(t *testing.T, m model.Model, req *model.Request) []*model.Response {
	t.Helper()
	ch, err := m.GenerateContent(context.Background(), req)
	require.NoError(t, err)
	var out []*model.Response
	for resp := range ch {
		out = append(out, resp)
	}
	return out
}

func mediaRequest() *model.Request {
	msg := model.NewUserMessage("what is this?")
	msg.ContentParts = []model.ContentPart{
		{Type: model.ContentTypeImage, Image: &model.Image{Data: []byte("png"), Format: "png"}},
		{Type: model.ContentTypeAudio, Audio: &model.Audio{Data: []byte("wav"), Format: "wav"}},
	}
	return &model.Request{Messages: []model.Message{msg}}
}

func partTexts(req *model.Request) []string {
	var texts []string
	for _, part := range req.Messages[0].ContentParts {
		if part.Type == model.ContentTypeText {
			texts = append(texts, *part.Text)
		}
	}
	return texts
}

func TestRetriesWithRejectedMediaAsText(t *testing.T) {
	for _, syncErr := range []bool{false, true} {
		inner := &scriptedModel{
			rejects: map[model.ContentType]string{model.ContentTypeAudio: "400: this model does not support audio input"},
			syncErr: syncErr,
		}
		m := New(inner)
		req := mediaRequest()

		got := run(t, m, req)

		require.Len(t, got, 1)
		assert.Nil(t, got[0].Error, "sync=%v", syncErr)
		require.Equal(t, 2, inner.calls())
		retried := inner.sent(1)
		assert.Equal(t, model.ContentTypeImage, retried.Messages[0].ContentParts[0].Type, "only the blamed type is converted")
		assert.Equal(t, []string{"[audio content (wav, 3 B) omitted: this model does not accept audio]"}, partTexts(retried))
		assert.Equal(t, model.ContentTypeAudio, req.Messages[0].ContentParts[1].Type, "caller's request is not modified")
	}
}

func TestRemembersRejectionAndConvertsUpFront(t *testing.T) {
	inner := &scriptedModel{rejects: map[model.ContentType]string{model.ContentTypeImage: "image_url is not supported for this model"}}
	m := New(inner)
	run(t, m, mediaRequest())

	got := run(t, m, mediaRequest())

	assert.Nil(t, got[0].Error)
	assert.Equal(t, 3, inner.calls(), "second request needs no retry")
	assert.Len(t, partTexts(inner.sent(2)), 1)
}

func TestConverterTextIsUsedAndCached(t *testing.T) {
	inner := &scriptedModel{rejects: map[model.ContentType]string{model.ContentTypeAudio: "audio input is not supported"}}
	conversions := 0
	m := New(inner, WithConverter(ConverterFunc(func(_ context.Context, part model.ContentPart) (string, bool) {
		if part.Type != model.ContentTypeAudio {
			return "", false
		}
		conversions++
		return "Transcript: hello", true
	})))

	run(t, m, mediaRequest())
	run(t, m, mediaRequest())

	assert.Equal(t, []string{"Transcript: hello"}, partTexts(inner.sent(2)))
	assert.Equal(t, 1, conversions, "same audio is converted once")
}

func TestBlamesEveryTypeWhenErrorNamesNone(t *testing.T) {
	inner := &scriptedModel{rejects: map[model.ContentType]string{model.ContentTypeImage: "multimodal input is not enabled"}}
	m := New(inner)

	run(t, m, mediaRequest())

	assert.Len(t, partTexts(inner.sent(1)), 2)
}

func TestLeavesOtherErrorsAlone(t *testing.T) {
	for _, msg := range []string{"429 rate limit exceeded", "upstream timeout while reading image", "invalid temperature"} {
		inner := &scriptedModel{rejects: map[model.ContentType]string{model.ContentTypeImage: msg}}
		m := New(inner)

		got := run(t, m, mediaRequest())

		require.Len(t, got, 1)
		require.NotNil(t, got[0].Error, msg)
		assert.Equal(t, 1, inner.calls(), msg)
	}
}

func TestWithUnsupportedConvertsBeforeFirstRequest(t *testing.T) {
	inner := &scriptedModel{}
	m := New(inner, WithUnsupported(model.ContentTypeAudio, model.ContentTypeImage))

	run(t, m, mediaRequest())

	assert.Equal(t, 1, inner.calls())
	assert.Len(t, partTexts(inner.sent(0)), 2)
}

func TestTextOnlyRequestsPassThrough(t *testing.T) {
	inner := &scriptedModel{}
	m := New(inner)
	req := &model.Request{Messages: []model.Message{model.NewUserMessage("hi")}}

	run(t, m, req)

	assert.Same(t, req, inner.sent(0))
	assert.Equal(t, "scripted", m.Info().Name)
}
