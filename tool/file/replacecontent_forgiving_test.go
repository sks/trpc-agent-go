//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package file

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func replaceIn(t *testing.T, content string, req replaceContentRequest) (string, string) {
	t.Helper()
	dir := t.TempDir()
	req.FileName = "f.go"
	path := filepath.Join(dir, req.FileName)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	rsp, err := (&fileToolSet{baseDir: dir}).replaceContent(context.Background(), &req)
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(got), rsp.Message
}

func TestReplaceContent_ReportsEveryMatchAndShowsSnippet(t *testing.T) {
	content := "a\nx := 1\nb\nx := 1\nc\n"

	got, msg := replaceIn(t, content, replaceContentRequest{OldString: "x := 1", NewString: "x := 2"})

	require.Equal(t, "a\nx := 2\nb\nx := 1\nc\n", got)
	require.Contains(t, msg, "Successfully replaced 1 of 2")
	require.Contains(t, msg, "occurs at lines 2, 4")
	require.Contains(t, msg, "     2\tx := 2")
}

func TestReplaceContent_MatchesIgnoringIndentationAndReindents(t *testing.T) {
	content := "func f() {\n\tif ok {\n\t\treturn 1\n\t}\n}\n"

	got, msg := replaceIn(t, content, replaceContentRequest{
		OldString: "    if ok {\n        return 1\n    }",
		NewString: "    if ok {\n        return 2\n    }",
	})

	require.Equal(t, "func f() {\n\tif ok {\n\t\treturn 2\n\t}\n}\n", got)
	require.Contains(t, msg, "matched at line 2 ignoring whitespace")
}

func TestReplaceContent_IgnoringWhitespaceKeepsCRLF(t *testing.T) {
	content := "one\r\ntwo  \r\nthree\r\n"

	got, _ := replaceIn(t, content, replaceContentRequest{OldString: "one\ntwo", NewString: "uno\ndos"})

	require.Equal(t, "uno\r\ndos\r\nthree\r\n", got)
}

func TestReplaceContent_AmbiguousWhitespaceMatchChangesNothing(t *testing.T) {
	content := "  x\n\tx\n"

	got, msg := replaceIn(t, content, replaceContentRequest{OldString: "x ", NewString: "y"})

	require.Equal(t, content, got)
	require.Contains(t, msg, "matches at lines 1, 2, so nothing was changed")
}

func TestReplaceContent_NotFoundSuggestsReadingExactText(t *testing.T) {
	got, msg := replaceIn(t, "abc\n", replaceContentRequest{OldString: "zzz", NewString: "y"})

	require.Equal(t, "abc\n", got)
	require.Contains(t, msg, "not found in 'f.go', not even ignoring whitespace")
}
