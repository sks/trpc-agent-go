//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2026 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//

// Package mediafallback provides a model.Model wrapper that keeps requests
// with images, audio, video or files working on models that cannot read them.
//
// Not every model accepts every kind of media, and a model's provider is often
// the only one that knows: a text-only model behind an OpenAI-compatible
// endpoint rejects an image with a 400. Without this wrapper that rejection
// ends the conversation. With it, the request is retried once with the media
// the provider rejected turned into text (a transcript or other text from a
// Converter, or a short note saying what was attached), and the wrapper
// remembers the rejection so later requests are converted up front.
package mediafallback

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"

	"trpc.group/trpc-go/trpc-agent-go/model"
)

// Converter turns a content part into text for a model that cannot read the
// part itself, for example an audio transcript or the text in an image. It
// returns ok=false when it has nothing for the part; the wrapper then sends a
// note instead.
type Converter interface {
	ConvertToText(ctx context.Context, part model.ContentPart) (text string, ok bool)
}

// ConverterFunc adapts a function to Converter.
type ConverterFunc func(ctx context.Context, part model.ContentPart) (string, bool)

// ConvertToText implements Converter.
func (f ConverterFunc) ConvertToText(ctx context.Context, part model.ContentPart) (string, bool) {
	return f(ctx, part)
}

// Option configures the wrapper.
type Option func(*fallbackModel)

// WithConverter sets the converter used to turn unsupported parts into text.
func WithConverter(c Converter) Option {
	return func(m *fallbackModel) { m.converter = c }
}

// WithUnsupported marks content types the model is known not to accept, so
// they are converted before the first request instead of after a rejection.
func WithUnsupported(types ...model.ContentType) Option {
	return func(m *fallbackModel) {
		for _, t := range types {
			m.rejected[t] = true
		}
	}
}

// maxCachedConversions bounds the converted-text cache.
const maxCachedConversions = 256

type fallbackModel struct {
	inner     model.Model
	converter Converter

	mu        sync.Mutex
	rejected  map[model.ContentType]bool
	converted map[[sha256.Size]byte]string
}

// New wraps inner so requests carrying media the model rejects are retried
// with that media turned into text.
func New(inner model.Model, opts ...Option) model.Model {
	m := &fallbackModel{
		inner:     inner,
		rejected:  map[model.ContentType]bool{},
		converted: map[[sha256.Size]byte]string{},
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Info returns the wrapped model's info.
func (m *fallbackModel) Info() model.Info {
	return m.inner.Info()
}

// SupportsProviderHistory forwards to the wrapped model.
func (m *fallbackModel) SupportsProviderHistory(protocol string) bool {
	h, ok := m.inner.(interface{ SupportsProviderHistory(string) bool })
	return ok && h.SupportsProviderHistory(protocol)
}

// ProjectProviderData forwards to the wrapped model.
func (m *fallbackModel) ProjectProviderData(data *model.ProviderData) (model.Message, error) {
	p, ok := m.inner.(interface {
		ProjectProviderData(*model.ProviderData) (model.Message, error)
	})
	if !ok {
		return model.Message{}, errors.New("mediafallback: wrapped model cannot project provider data")
	}
	return p.ProjectProviderData(data)
}

// ProjectProviderDataWithRequest forwards to the wrapped model.
func (m *fallbackModel) ProjectProviderDataWithRequest(request *model.Request, data *model.ProviderData) (model.Message, error) {
	p, ok := m.inner.(interface {
		ProjectProviderDataWithRequest(*model.Request, *model.ProviderData) (model.Message, error)
	})
	if ok {
		return p.ProjectProviderDataWithRequest(request, data)
	}
	return m.ProjectProviderData(data)
}

// InputTokenBudget forwards to the wrapped model; 0 means unknown.
func (m *fallbackModel) InputTokenBudget(ctx context.Context, request *model.Request) int {
	b, ok := m.inner.(interface {
		InputTokenBudget(context.Context, *model.Request) int
	})
	if !ok {
		return 0
	}
	return b.InputTokenBudget(ctx, request)
}

// GenerateContent sends the request, converting media the model is known to
// reject. If the provider rejects the media that remains, the request is sent
// once more with that media converted too.
func (m *fallbackModel) GenerateContent(ctx context.Context, request *model.Request) (<-chan *model.Response, error) {
	if request == nil || len(mediaTypes(request)) == 0 {
		return m.inner.GenerateContent(ctx, request)
	}
	first := m.convert(ctx, request, m.knownRejected())
	ch, err := m.inner.GenerateContent(ctx, first)
	if err != nil {
		retry, blamed, ok := m.retryRequest(ctx, first, err.Error())
		if !ok {
			return nil, err
		}
		out := make(chan *model.Response, 1)
		go func() {
			defer close(out)
			m.relayRetry(ctx, retry, blamed, out)
		}()
		return out, nil
	}
	out := make(chan *model.Response, 1)
	go m.forward(ctx, first, ch, out)
	return out, nil
}

// forward relays ch to out. When the first response is a media rejection, it
// drops ch and relays the retried request's responses instead.
func (m *fallbackModel) forward(ctx context.Context, sent *model.Request, ch <-chan *model.Response, out chan<- *model.Response) {
	defer close(out)
	head, ok := <-ch
	if !ok {
		return
	}
	if head != nil && head.Error != nil {
		if retry, blamed, retryOK := m.retryRequest(ctx, sent, responseErrorText(head.Error)); retryOK {
			go drain(ch)
			m.relayRetry(ctx, retry, blamed, out)
			return
		}
	}
	if !send(ctx, out, head) {
		go drain(ch)
		return
	}
	for resp := range ch {
		if !send(ctx, out, resp) {
			go drain(ch)
			return
		}
	}
}

// relayRetry sends the converted request and relays its responses. The
// rejected types are remembered only once the retry's first response is not
// an error, so a wrong guess about the cause is not kept.
func (m *fallbackModel) relayRetry(ctx context.Context, retry *model.Request, blamed map[model.ContentType]bool, out chan<- *model.Response) {
	ch, err := m.inner.GenerateContent(ctx, retry)
	if err != nil {
		send(ctx, out, &model.Response{Error: &model.ResponseError{Message: err.Error(), Type: model.ErrorTypeAPIError}, Done: true})
		return
	}
	first := true
	for resp := range ch {
		if first && resp != nil && resp.Error == nil {
			m.learn(blamed)
		}
		first = false
		if !send(ctx, out, resp) {
			go drain(ch)
			return
		}
	}
}

// retryRequest decides whether errText is a rejection of media still in
// sent and returns the request with the blamed content types converted.
func (m *fallbackModel) retryRequest(ctx context.Context, sent *model.Request, errText string) (*model.Request, map[model.ContentType]bool, bool) {
	remaining := mediaTypes(sent)
	if len(remaining) == 0 || !mediaRejection(errText) {
		return nil, nil, false
	}
	blamed := blamedTypes(errText, remaining)
	return m.convert(ctx, sent, blamed), blamed, true
}

// learn records content types the model rejected.
func (m *fallbackModel) learn(types map[model.ContentType]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for t := range types {
		m.rejected[t] = true
	}
}

func (m *fallbackModel) knownRejected() map[model.ContentType]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	known := make(map[model.ContentType]bool, len(m.rejected))
	for t := range m.rejected {
		known[t] = true
	}
	return known
}

// convert returns request with every part of the given types replaced by
// text. The original request and its messages are not modified.
func (m *fallbackModel) convert(ctx context.Context, request *model.Request, types map[model.ContentType]bool) *model.Request {
	if len(types) == 0 {
		return request
	}
	var messages []model.Message
	for i, msg := range request.Messages {
		if !hasTypes(msg, types) {
			continue
		}
		if messages == nil {
			messages = append([]model.Message(nil), request.Messages...)
		}
		parts := make([]model.ContentPart, 0, len(msg.ContentParts))
		for _, part := range msg.ContentParts {
			if !types[part.Type] {
				parts = append(parts, part)
				continue
			}
			text := m.textFor(ctx, part)
			parts = append(parts, model.ContentPart{Type: model.ContentTypeText, Text: &text})
		}
		messages[i].ContentParts = parts
	}
	if messages == nil {
		return request
	}
	converted := *request
	converted.Messages = messages
	return &converted
}

// textFor returns the converter's text for part, cached by content, or a
// note when there is none.
func (m *fallbackModel) textFor(ctx context.Context, part model.ContentPart) string {
	reason := "this model does not accept " + string(part.Type)
	if m.converter == nil {
		return model.OmittedContentNote(part, reason)
	}
	key, keyed := partKey(part)
	if keyed {
		m.mu.Lock()
		cached, hit := m.converted[key]
		m.mu.Unlock()
		if hit {
			return cached
		}
	}
	text, ok := m.converter.ConvertToText(ctx, part)
	if !ok || strings.TrimSpace(text) == "" {
		return model.OmittedContentNote(part, reason)
	}
	if keyed {
		m.mu.Lock()
		if len(m.converted) >= maxCachedConversions {
			clear(m.converted)
		}
		m.converted[key] = text
		m.mu.Unlock()
	}
	return text
}

// partKey identifies a part by its type and payload for the conversion cache.
func partKey(part model.ContentPart) ([sha256.Size]byte, bool) {
	var payload []byte
	switch {
	case part.Image != nil:
		payload = append([]byte(part.Image.URL), part.Image.Data...)
	case part.Audio != nil:
		payload = append([]byte(part.Audio.URL), part.Audio.Data...)
	case part.Video != nil:
		payload = append([]byte(part.Video.URL), part.Video.Data...)
	case part.File != nil:
		payload = append([]byte(part.File.FileID+"\x00"+part.File.URL+"\x00"), part.File.Data...)
	default:
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(append([]byte(string(part.Type)+"\x00"), payload...)), true
}

// mediaTypes returns the non-text content types present in request.
func mediaTypes(request *model.Request) map[model.ContentType]bool {
	found := map[model.ContentType]bool{}
	for _, msg := range request.Messages {
		for _, part := range msg.ContentParts {
			if part.Type != model.ContentTypeText && part.Type != "" {
				found[part.Type] = true
			}
		}
	}
	return found
}

func hasTypes(msg model.Message, types map[model.ContentType]bool) bool {
	for _, part := range msg.ContentParts {
		if types[part.Type] {
			return true
		}
	}
	return false
}

// transientMarkers identify errors a retry without media would not fix.
var transientMarkers = []string{
	"rate limit", "rate_limit", "too many requests", "429", "timeout", "timed out",
	"overloaded", "unavailable", "connection", "quota", "context length", "context_length",
	"maximum context", "too long", "unauthorized", "401", "403", "invalid api key", "canceled",
}

// mediaMarkers identify errors about the request's content.
var mediaMarkers = []string{
	"image", "audio", "video", "file", "document", "pdf", "media", "mime",
	"multimodal", "multi-modal", "modality", "modalities", "vision",
	"content type", "content part", "content_part", "input_audio", "image_url",
}

// mediaRejection reports whether errText reads like the provider refusing
// the request's content, as opposed to a transient or account failure.
func mediaRejection(errText string) bool {
	text := strings.ToLower(errText)
	for _, marker := range transientMarkers {
		if strings.Contains(text, marker) {
			return false
		}
	}
	for _, marker := range mediaMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// typeWords maps the words a provider uses in errors to content types.
var typeWords = map[model.ContentType][]string{
	model.ContentTypeImage: {"image", "vision", "picture", "png", "jpeg", "jpg"},
	model.ContentTypeAudio: {"audio", "sound", "speech", "wav", "mp3"},
	model.ContentTypeVideo: {"video", "mp4"},
	model.ContentTypeFile:  {"file", "document", "pdf"},
}

// blamedTypes returns the present types errText names, or every present type
// when it names none of them.
func blamedTypes(errText string, present map[model.ContentType]bool) map[model.ContentType]bool {
	text := strings.ToLower(errText)
	blamed := map[model.ContentType]bool{}
	for t := range present {
		for _, word := range typeWords[t] {
			if strings.Contains(text, word) {
				blamed[t] = true
				break
			}
		}
	}
	if len(blamed) == 0 {
		return present
	}
	return blamed
}

func responseErrorText(e *model.ResponseError) string {
	parts := []string{e.Message, e.Type}
	if e.Code != nil {
		parts = append(parts, *e.Code)
	}
	if e.Param != nil {
		parts = append(parts, *e.Param)
	}
	return strings.Join(parts, " ")
}

func send(ctx context.Context, out chan<- *model.Response, resp *model.Response) bool {
	select {
	case out <- resp:
		return true
	case <-ctx.Done():
		return false
	}
}

func drain(ch <-chan *model.Response) {
	for range ch {
	}
}
