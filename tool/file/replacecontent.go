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
	"errors"
	"fmt"
	"os"
	"strings"

	"trpc.group/trpc-go/trpc-agent-go/internal/fileref"
	"trpc.group/trpc-go/trpc-agent-go/tool"
	"trpc.group/trpc-go/trpc-agent-go/tool/function"
)

// replaceContentRequest represents the input for the replace content
// operation.
type replaceContentRequest struct {
	FileName string `json:"file_name" jsonschema:"description=File path under base_directory to modify; relative or absolute inside it"`
	// OldString is replaced by NewString. It can be multi-line.
	OldString string `json:"old_string" jsonschema:"description=Existing text to replace; supports multi-line content"`
	// NewString is inserted in place of OldString. It can be multi-line.
	NewString string `json:"new_string" jsonschema:"description=Replacement text; supports multi-line content"`
	// NumReplacements limits replacements (default 1). Negative means all.
	NumReplacements int `json:"num_replacements,omitempty" jsonschema:"description=Optional replacement limit; 0 means 1 and negative means replace all matches"`
}

// replaceContentResponse represents the output from the replace content
// operation.
type replaceContentResponse struct {
	BaseDirectory string `json:"base_directory"`
	FileName      string `json:"file_name"`
	Message       string `json:"message"`
}

// replaceContent performs the replace content operation.
func (f *fileToolSet) replaceContent(
	_ context.Context,
	req *replaceContentRequest,
) (*replaceContentResponse, error) {
	rsp := &replaceContentResponse{
		BaseDirectory: f.baseDir,
		FileName:      req.FileName,
	}
	ref, err := fileref.Parse(req.FileName)
	if err != nil {
		rsp.Message = fmt.Sprintf("Error: %v", err)
		return rsp, err
	}
	if ref.Scheme != "" {
		rsp.Message = fmt.Sprintf(
			"Error: replace_content does not support %s:// refs",
			ref.Scheme,
		)
		return rsp, fmt.Errorf(
			"replace_content does not support %s:// refs",
			ref.Scheme,
		)
	}
	// Validate old string.
	if req.OldString == "" {
		rsp.Message = "Error: old_string cannot be empty"
		return rsp, errors.New("old_string cannot be empty")
	}
	if req.OldString == req.NewString {
		rsp.Message = "old_string equals new_string; no changes made"
		return rsp, nil
	}
	// Resolve path and ensure it's a regular file.
	filePath, err := f.resolvePath(req.FileName)
	if err != nil {
		rsp.Message = fmt.Sprintf("Error: %v", err)
		return rsp, err
	}
	st, err := os.Stat(filePath)
	if err != nil {
		rsp.Message = fmt.Sprintf(
			"Error: cannot access file '%s': %v. %s",
			req.FileName,
			err,
			f.missingFileHint(),
		)
		return rsp, fmt.Errorf(
			"accessing file '%s' under base directory '%s': %w",
			req.FileName,
			f.baseDir,
			err,
		)
	}
	if st.IsDir() {
		rsp.Message = fmt.Sprintf(
			"Error: '%s' is a directory, not a file",
			req.FileName,
		)
		return rsp, fmt.Errorf("target path '%s' is a directory", req.FileName)
	}
	// Read file.
	data, err := os.ReadFile(filePath)
	if err != nil {
		rsp.Message = fmt.Sprintf("Error: reading file '%s': %v", req.FileName, err)
		return rsp, fmt.Errorf("reading file '%s': %w", req.FileName, err)
	}
	content := string(data)
	// Check if old string is found.
	totalCount := strings.Count(content, req.OldString)
	if totalCount == 0 {
		return f.replaceIgnoringWhitespace(rsp, req, filePath, st.Mode(), content)
	}
	// Calculate number of replacements.
	numReplacements := req.NumReplacements
	if numReplacements == 0 {
		numReplacements = 1
	}
	if numReplacements < 0 || numReplacements > totalCount {
		numReplacements = totalCount
	}
	// Replace old string with new string.
	newContent := strings.Replace(
		content,
		req.OldString,
		req.NewString,
		numReplacements,
	)
	// Write back preserving permissions.
	err = os.WriteFile(filePath, []byte(newContent), st.Mode())
	if err != nil {
		rsp.Message = fmt.Sprintf("Error: writing file '%s': %v", req.FileName, err)
		return rsp, fmt.Errorf("writing file '%s': %w", req.FileName, err)
	}
	matchLines := exactMatchLines(content, req.OldString)
	first := matchLines[0]
	rsp.Message = fmt.Sprintf(
		"Successfully replaced %d of %d in '%s'",
		numReplacements,
		totalCount,
		req.FileName,
	)
	if numReplacements < totalCount {
		rsp.Message += fmt.Sprintf(
			" (old_string occurs at lines %s; only the first %d replaced. "+
				"Add surrounding lines to old_string to target another, or set num_replacements=-1 to replace all)",
			formatLines(matchLines), numReplacements,
		)
	}
	rsp.Message += ". Edited text:\n" + snippet(newContent, first, first+strings.Count(req.NewString, "\n"))
	return rsp, nil
}

// replaceIgnoringWhitespace is the fallback when old_string is not in the
// file verbatim: it matches line by line ignoring indentation, trailing
// spaces and line endings, the usual way a model's copy of a file drifts.
// A single match is replaced, with new_string re-indented to the file's
// indentation; several matches change nothing and report their lines; no
// match reports how to get the exact text.
func (f *fileToolSet) replaceIgnoringWhitespace(
	rsp *replaceContentResponse,
	req *replaceContentRequest,
	filePath string,
	mode os.FileMode,
	content string,
) (*replaceContentResponse, error) {
	spans := whitespaceInsensitiveMatches(content, req.OldString)
	if len(spans) == 0 {
		rsp.Message = fmt.Sprintf(
			"'%s' not found in '%s', not even ignoring whitespace. "+
				"Read the current text with read_file (start_line/num_lines) and copy old_string exactly",
			req.OldString,
			req.FileName,
		)
		return rsp, nil
	}
	if len(spans) > 1 {
		lines := make([]int, 0, len(spans))
		for _, sp := range spans {
			lines = append(lines, lineNumber(content, sp.start))
		}
		rsp.Message = fmt.Sprintf(
			"old_string is not in '%s' verbatim; ignoring whitespace it matches at lines %s, "+
				"so nothing was changed. Add surrounding lines to old_string to make it unique",
			req.FileName,
			formatLines(lines),
		)
		return rsp, nil
	}
	sp := spans[0]
	matched := content[sp.start:sp.end]
	replacement := reindent(req.NewString, req.OldString, matched)
	if strings.Contains(matched, "\r\n") {
		replacement = strings.ReplaceAll(strings.ReplaceAll(replacement, "\r\n", "\n"), "\n", "\r\n")
		// The span ends before the last line's "\n", so it holds that
		// line's "\r"; keep it.
		if strings.HasSuffix(matched, "\r") {
			replacement += "\r"
		}
	}
	newContent := content[:sp.start] + replacement + content[sp.end:]
	if err := os.WriteFile(filePath, []byte(newContent), mode); err != nil {
		rsp.Message = fmt.Sprintf("Error: writing file '%s': %v", req.FileName, err)
		return rsp, fmt.Errorf("writing file '%s': %w", req.FileName, err)
	}
	first := lineNumber(content, sp.start)
	rsp.Message = fmt.Sprintf(
		"Successfully replaced 1 of 1 in '%s' (old_string matched at line %d ignoring whitespace differences; "+
			"new_string was re-indented to match). Edited text:\n%s",
		req.FileName,
		first,
		snippet(newContent, first, first+strings.Count(replacement, "\n")),
	)
	return rsp, nil
}

// replaceContentTool returns a callable tool for replacing content in a file.
func (f *fileToolSet) replaceContentTool() tool.CallableTool {
	return function.NewFunctionTool(
		f.replaceContent,
		function.WithName("replace_content"),
		function.WithDescription(
			"Replace a string in a file under base_directory. "+
				"Supports multi-line old_string/new_string. "+
				"If old_string is not in the file verbatim, a unique match ignoring "+
				"indentation, trailing spaces and line endings is used (new_string is "+
				"re-indented to fit). The result lists every match's line number and "+
				"shows the edited lines.",
		),
	)
}
