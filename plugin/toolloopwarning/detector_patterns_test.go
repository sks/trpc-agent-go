//
// Tencent is pleased to support the open source community by making trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//

package toolloopwarning

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"trpc.group/trpc-go/trpc-agent-go/model"
)

// singleCallRounds builds one complete round per (tool, args, result) step.
func singleCallRounds(steps ...[3]string) []model.Message {
	messages := []model.Message{model.NewUserMessage("run")}
	for i, step := range steps {
		id := fmt.Sprintf("call-%d", i)
		messages = append(messages, roundMessages(
			[]model.ToolCall{newToolCall(id, step[0], step[1])},
			[]model.Message{model.NewToolMessage(id, step[0], step[2])},
		)...)
	}
	return messages
}

func TestLoopDetectorAlternation(t *testing.T) {
	edit := [3]string{"edit", `{"old":"a","new":"b"}`, "ok"}
	revert := [3]string{"edit", `{"old":"b","new":"a"}`, "ok"}
	other := [3]string{"read", `{"path":"x"}`, "x"}
	d := loopDetector{alternationCycles: 3}

	require.True(t, d.looping(singleCallRounds(edit, revert, edit, revert, edit, revert)))
	require.False(t, d.looping(singleCallRounds(edit, revert, edit, revert)), "only two cycles")
	require.False(t, d.looping(singleCallRounds(edit, revert, other, revert, edit, revert)))
	require.False(t, loopDetector{}.looping(singleCallRounds(edit, revert, edit, revert, edit, revert)), "disabled by default")

	excluded := loopDetector{alternationCycles: 3, excludedToolNames: map[string]struct{}{"edit": {}}}
	require.False(t, excluded.looping(singleCallRounds(edit, revert, edit, revert, edit, revert)))
}

func TestLoopDetectorRepeatedCall(t *testing.T) {
	build := [3]string{"run_shell", `{"command":"make"}`, "error: missing header"}
	tweak1 := [3]string{"edit", `{"old":"a","new":"b"}`, "ok"}
	tweak2 := [3]string{"edit", `{"old":"c","new":"d"}`, "ok"}
	fixed := [3]string{"run_shell", `{"command":"make"}`, "built"}
	d := loopDetector{repeatThreshold: 3, repeatWindow: 8}

	require.True(t, d.looping(singleCallRounds(build, tweak1, build, tweak2, build)))
	require.False(t, d.looping(singleCallRounds(build, tweak1, build, tweak2, fixed)), "result changed")
	require.False(t, d.looping(singleCallRounds(build, tweak1, build, tweak2)), "latest round is not the repeat")
	require.False(t, d.looping(singleCallRounds(build, tweak1, tweak2, tweak1, tweak2, tweak1, tweak2, build, tweak1, build)),
		"the first build is outside the 8-round window")
	require.False(t, loopDetector{}.looping(singleCallRounds(build, tweak1, build, tweak2, build)), "disabled by default")
}
