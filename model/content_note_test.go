//
// Tencent is pleased to support the open source community by making trpc-agent-go available.
//
// Copyright (C) 2026 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOmittedContentNote(t *testing.T) {
	for _, tc := range []struct {
		name string
		part ContentPart
		want string
	}{
		{
			name: "audio with data",
			part: ContentPart{Type: ContentTypeAudio, Audio: &Audio{Data: make([]byte, 2048), Format: "wav"}},
			want: "[audio content (wav, 2 KB) omitted: this model does not accept audio]",
		},
		{
			name: "named file",
			part: ContentPart{Type: ContentTypeFile, File: &File{Name: "notes.docx", MimeType: "application/msword", Data: []byte("x")}},
			want: "[file content (notes.docx, application/msword, 1 B) omitted: this model does not accept audio]",
		},
		{
			name: "video url",
			part: ContentPart{Type: ContentTypeVideo, Video: &Video{URL: "https://example.test/clip.mp4"}},
			want: "[video content (clip.mp4) omitted: this model does not accept audio]",
		},
		{name: "empty part", part: ContentPart{}, want: "[unknown content omitted: this model does not accept audio]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, OmittedContentNote(tc.part, "this model does not accept audio"))
		})
	}
}
