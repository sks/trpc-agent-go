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
	"fmt"
	"path"
	"strings"
)

// OmittedContentNote returns the text an adapter sends in place of a content
// part its provider cannot accept, such as audio for a model that only reads
// text and images. reason says why, for example "this model does not accept
// audio". Sending a note instead of failing the request keeps the
// conversation going and tells the model that something was attached, what it
// was, and that it could not be shown.
func OmittedContentNote(part ContentPart, reason string) string {
	var details []string
	if name := contentPartName(part); name != "" {
		details = append(details, name)
	}
	if format := contentPartFormat(part); format != "" {
		details = append(details, format)
	}
	if size := contentPartSize(part); size > 0 {
		details = append(details, humanBytes(size))
	}
	kind := string(part.Type)
	if kind == "" {
		kind = "unknown"
	}
	note := "[" + kind + " content"
	if len(details) > 0 {
		note += " (" + strings.Join(details, ", ") + ")"
	}
	note += " omitted"
	if reason = strings.TrimSpace(reason); reason != "" {
		note += ": " + reason
	}
	return note + "]"
}

func contentPartName(part ContentPart) string {
	switch {
	case part.File != nil && part.File.Name != "":
		return part.File.Name
	case part.File != nil && part.File.URL != "":
		return path.Base(part.File.URL)
	case part.Image != nil && part.Image.URL != "" && !strings.HasPrefix(part.Image.URL, "data:"):
		return path.Base(part.Image.URL)
	case part.Audio != nil && part.Audio.URL != "":
		return path.Base(part.Audio.URL)
	case part.Video != nil && part.Video.URL != "":
		return path.Base(part.Video.URL)
	}
	return ""
}

func contentPartFormat(part ContentPart) string {
	switch {
	case part.Image != nil:
		return part.Image.Format
	case part.Audio != nil:
		return part.Audio.Format
	case part.Video != nil:
		return part.Video.Format
	case part.File != nil:
		return part.File.MimeType
	}
	return ""
}

func contentPartSize(part ContentPart) int {
	switch {
	case part.Image != nil:
		return len(part.Image.Data)
	case part.Audio != nil:
		return len(part.Audio.Data)
	case part.Video != nil:
		return len(part.Video.Data)
	case part.File != nil:
		return len(part.File.Data)
	}
	return 0
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
