//
// Tencent is pleased to support the open source community by making trpc-agent-go available.
//
// Copyright (C) 2026 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package openai

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"trpc.group/trpc-go/trpc-agent-go/model"
)

func TestConvertMessages_ToolResultMediaFollowsToolBlock(t *testing.T) {
	m := New("gpt-4o", WithAPIKey("test-key"))
	label := " (board)"
	image := model.NewToolMessage("call_1", "view_image", "Loaded board.png")
	image.ContentParts = []model.ContentPart{
		{Type: model.ContentTypeText, Text: &label},
		{Type: model.ContentTypeImage, Image: &model.Image{Data: []byte("png-bytes"), Format: "png"}},
	}
	plain := model.NewToolMessage("call_2", "run_shell", "ok")
	messages := []model.Message{
		model.NewUserMessage("look"),
		{Role: model.RoleAssistant, ToolCalls: []model.ToolCall{
			{ID: "call_1", Type: "function", Function: model.FunctionDefinitionParam{Name: "view_image"}},
			{ID: "call_2", Type: "function", Function: model.FunctionDefinitionParam{Name: "run_shell"}},
		}},
		image,
		plain,
		model.NewAssistantMessage("done"),
	}

	out := m.convertMessages(messages)

	require.Len(t, out, 6)
	require.NotNil(t, out[2].OfTool)
	assert.Equal(t, "Loaded board.png (board)", out[2].OfTool.Content.OfString.Value)
	require.NotNil(t, out[3].OfTool, "tool results stay contiguous")
	require.NotNil(t, out[4].OfUser, "media follows the whole tool block")
	parts := out[4].OfUser.Content.OfArrayOfContentParts
	require.Len(t, parts, 2)
	assert.Equal(t, "Content returned by tool call call_1 (view_image):", parts[0].OfText.Text)
	require.NotNil(t, parts[1].OfImageURL)
	assert.Contains(t, parts[1].OfImageURL.ImageURL.URL, "data:image/png;base64,")
	require.NotNil(t, out[5].OfAssistant)
	assert.Len(t, messages, 5, "input is not modified")
}

func TestConvertMessages_ToolMediaAtEndOfHistory(t *testing.T) {
	m := New("gpt-4o", WithAPIKey("test-key"))
	result := model.NewToolMessage("call_1", "view_image", "")
	result.AddImageURL("https://example.test/a.png", "auto")

	out := m.convertMessages([]model.Message{
		{Role: model.RoleAssistant, ToolCalls: []model.ToolCall{{ID: "call_1", Type: "function", Function: model.FunctionDefinitionParam{Name: "view_image"}}}},
		result,
	})

	require.Len(t, out, 3)
	require.NotNil(t, out[2].OfUser)
	body, err := json.Marshal(out[2])
	require.NoError(t, err)
	assert.Contains(t, string(body), "https://example.test/a.png")
}

func TestConvertMessages_TextOnlyToolResultsUnchanged(t *testing.T) {
	m := New("gpt-4o", WithAPIKey("test-key"))
	text := "tail"
	result := model.NewToolMessage("call_1", "run_shell", "head-")
	result.ContentParts = []model.ContentPart{{Type: model.ContentTypeText, Text: &text}}

	out := m.convertMessages([]model.Message{result})

	require.Len(t, out, 1)
	assert.Equal(t, "head-tail", out[0].OfTool.Content.OfString.Value)
}

func TestConvertMessages_UnsendableUserMediaBecomesNotes(t *testing.T) {
	m := New("gpt-4o", WithAPIKey("test-key"))
	msg := model.NewUserMessage("here:")
	msg.ContentParts = []model.ContentPart{
		{Type: model.ContentTypeImage, Image: &model.Image{}},
		{Type: model.ContentTypeAudio, Audio: &model.Audio{Data: []byte{1}, Format: "flac"}},
		{Type: model.ContentTypeAudio, Audio: &model.Audio{Data: []byte{1}, Format: "audio/mpeg"}},
	}

	out := m.convertMessages([]model.Message{msg})

	parts := out[0].OfUser.Content.OfArrayOfContentParts
	require.Len(t, parts, 4)
	assert.Equal(t, "[image content omitted: image has no data or URL]", parts[1].OfText.Text)
	assert.Equal(t, "[audio content (flac, 1 B) omitted: Chat Completions accepts wav or mp3 audio only]", parts[2].OfText.Text)
	assert.Equal(t, "mp3", parts[3].OfInputAudio.InputAudio.Format)
}
