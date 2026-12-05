//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//

package toolloopwarning

// Option configures the tool-loop warning plugin.
type Option func(*options)

type options struct {
	warning           string
	excludedToolNames map[string]struct{}
	alternationCycles int
	repeatThreshold   int
	repeatWindow      int
}

func newOptions(opts ...Option) *options {
	o := &options{warning: defaultWarning}
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
	return o
}

// WithWarningMessage sets the temporary user-role instruction added to a model
// request after a repeated tool round. An empty message leaves the default
// unchanged.
func WithWarningMessage(message string) Option {
	return func(o *options) {
		if message != "" {
			o.warning = message
		}
	}
}

// WithExcludedToolNames excludes named tools from loop detection. A round
// containing any excluded tool breaks adjacency and never triggers a warning.
// Repeated uses add to the exclusion set rather than replacing it. Empty names,
// including nil or empty input, are ignored.
func WithExcludedToolNames(names ...string) Option {
	return func(o *options) {
		if o.excludedToolNames == nil {
			o.excludedToolNames = make(map[string]struct{})
		}
		for _, name := range names {
			if name != "" {
				o.excludedToolNames[name] = struct{}{}
			}
		}
	}
}

// WithAlternationDetection also warns when the trailing tool rounds alternate
// between two different rounds (A, B, A, B, ...) for the given number of full
// cycles, such as an edit and its revert. Rounds compare by tool names,
// canonical arguments and results, as for identical rounds. cycles below 2
// disables the check (the default).
func WithAlternationDetection(cycles int) Option {
	return func(o *options) {
		o.alternationCycles = cycles
	}
}

// WithRepeatedCallDetection also warns when the latest round repeats a single
// tool call (same name, canonical arguments and result) that already appeared
// at least threshold-1 times within the trailing window rounds, even when
// other calls happened in between, such as the same failing build retried
// after unrelated edits. threshold below 2 or a window smaller than threshold
// disables the check (the default).
func WithRepeatedCallDetection(threshold, window int) Option {
	return func(o *options) {
		o.repeatThreshold = threshold
		o.repeatWindow = window
	}
}
