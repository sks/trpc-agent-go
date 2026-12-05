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
	"fmt"
	"strings"
)

const (
	// snippetContextLines is how many unchanged lines are shown around an
	// edit in the replace_content result.
	snippetContextLines = 2
	// snippetMaxLines caps the snippet so large edits stay cheap.
	snippetMaxLines = 16
	// maxReportedMatchLines caps how many match line numbers are listed.
	maxReportedMatchLines = 10
)

// textSpan is a byte range [start, end) of the file content.
type textSpan struct {
	start, end int
}

// lineNumber returns the 1-based line containing byte offset off.
func lineNumber(content string, off int) int {
	return strings.Count(content[:off], "\n") + 1
}

// exactMatchLines returns the 1-based starting lines of every occurrence of
// old in content.
func exactMatchLines(content, old string) []int {
	var lines []int
	for from := 0; ; {
		i := strings.Index(content[from:], old)
		if i < 0 {
			return lines
		}
		lines = append(lines, lineNumber(content, from+i))
		from += i + len(old)
	}
}

// contentLine is one line of the file with its byte range (without the
// trailing newline).
type contentLine struct {
	start, end int
	text       string
}

func splitContentLines(content string) []contentLine {
	var lines []contentLine
	start := 0
	for start <= len(content) {
		end := strings.IndexByte(content[start:], '\n')
		if end < 0 {
			lines = append(lines, contentLine{start: start, end: len(content), text: content[start:]})
			return lines
		}
		lines = append(lines, contentLine{start: start, end: start + end, text: content[start : start+end]})
		start += end + 1
	}
	return lines
}

// normalizedLines trims every line and drops leading and trailing blank
// lines, so whitespace and CRLF differences do not prevent a match.
func normalizedLines(s string) []string {
	raw := strings.Split(s, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		out = append(out, strings.TrimSpace(line))
	}
	for len(out) > 0 && out[0] == "" {
		out = out[1:]
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// whitespaceInsensitiveMatches finds the line ranges of content whose lines
// equal old's lines after trimming each line, the fallback when old_string
// differs from the file only in indentation, trailing spaces or line endings.
func whitespaceInsensitiveMatches(content, old string) []textSpan {
	want := normalizedLines(old)
	if len(want) == 0 {
		return nil
	}
	lines := splitContentLines(content)
	var spans []textSpan
	for i := 0; i+len(want) <= len(lines); i++ {
		matched := true
		for j, w := range want {
			if strings.TrimSpace(lines[i+j].text) != w {
				matched = false
				break
			}
		}
		if matched {
			spans = append(spans, textSpan{start: lines[i].start, end: lines[i+len(want)-1].end})
		}
	}
	return spans
}

// leadingIndent returns the whitespace prefix of the first non-blank line.
func leadingIndent(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
	}
	return ""
}

// reindent rewrites new so it is indented like the matched file text rather
// than like old: the base indentation is swapped, and when one side indents
// with spaces and the other with tabs, every indent level is converted
// (e.g. four spaces per tab), keeping relative indentation.
func reindent(newText, oldText, matched string) string {
	from, to := leadingIndent(oldText), leadingIndent(matched)
	text := strings.Trim(newText, "\n")
	if from == to {
		return text
	}
	fromUnit, toUnit := indentUnits(from, to)
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if fromUnit != "" {
			lines[i] = convertIndent(line, fromUnit, toUnit)
			continue
		}
		lines[i] = to + strings.TrimPrefix(line, from)
	}
	return strings.Join(lines, "\n")
}

// indentUnits returns one indent level on each side when from and to use
// different characters (only spaces vs only tabs) and the widths divide
// evenly; otherwise it returns empty units and reindent swaps the prefix.
func indentUnits(from, to string) (string, string) {
	spacesToTabs := strings.Trim(from, " ") == "" && strings.Trim(to, "\t") == ""
	tabsToSpaces := strings.Trim(from, "\t") == "" && strings.Trim(to, " ") == ""
	if from == "" || to == "" || (!spacesToTabs && !tabsToSpaces) {
		return "", ""
	}
	if spacesToTabs && len(from)%len(to) == 0 {
		return strings.Repeat(" ", len(from)/len(to)), "\t"
	}
	if tabsToSpaces && len(to)%len(from) == 0 {
		return "\t", strings.Repeat(" ", len(to)/len(from))
	}
	return "", ""
}

// convertIndent replaces each leading fromUnit of line with toUnit.
func convertIndent(line, fromUnit, toUnit string) string {
	levels := 0
	rest := line
	for strings.HasPrefix(rest, fromUnit) {
		rest = rest[len(fromUnit):]
		levels++
	}
	return strings.Repeat(toUnit, levels) + rest
}

// snippet renders the lines from firstLine to lastLine (1-based) with
// context and line numbers, capped at snippetMaxLines.
func snippet(content string, firstLine, lastLine int) string {
	lines := strings.Split(content, "\n")
	from := max(firstLine-snippetContextLines, 1)
	to := min(lastLine+snippetContextLines, len(lines))
	to = min(to, from+snippetMaxLines-1)
	var b strings.Builder
	for n := from; n <= to; n++ {
		fmt.Fprintf(&b, "%6d\t%s\n", n, lines[n-1])
	}
	return b.String()
}

// formatLines lists line numbers, capped at maxReportedMatchLines.
func formatLines(lines []int) string {
	parts := make([]string, 0, min(len(lines), maxReportedMatchLines))
	for i, n := range lines {
		if i == maxReportedMatchLines {
			parts = append(parts, fmt.Sprintf("and %d more", len(lines)-i))
			break
		}
		parts = append(parts, fmt.Sprint(n))
	}
	return strings.Join(parts, ", ")
}
