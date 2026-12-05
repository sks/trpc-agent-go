//go:build !windows

//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package local_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"trpc.group/trpc-go/trpc-agent-go/codeexecutor"
	"trpc.group/trpc-go/trpc-agent-go/codeexecutor/local"
)

func runBash(
	t *testing.T, exec *local.CodeExecutor, code string,
) (string, time.Duration) {
	t.Helper()
	start := time.Now()
	res, err := exec.ExecuteCode(context.Background(),
		codeexecutor.CodeExecutionInput{
			CodeBlocks: []codeexecutor.CodeBlock{
				{Language: "bash", Code: code},
			},
		})
	require.NoError(t, err)
	return res.Output, time.Since(start)
}

func TestExecuteCode_TimeoutKillsProcessGroup(t *testing.T) {
	exec := local.New(
		local.WithWorkDir(t.TempDir()),
		local.WithTimeout(500*time.Millisecond),
	)
	// `cat` keeps the output pipe open after bash is killed; killing only
	// bash used to block the call for the full 30s.
	out, elapsed := runBash(t, exec, "sleep 30 | cat")
	require.Less(t, elapsed, 10*time.Second)
	require.Contains(t, out, "Error executing code block 0")
	require.Contains(t, out, "command timed out after 500ms")
	require.Contains(t, out, context.DeadlineExceeded.Error())
}

func TestExecuteCode_FailureIsNotReportedAsTimeout(t *testing.T) {
	exec := local.New(
		local.WithWorkDir(t.TempDir()),
		local.WithTimeout(10*time.Second),
	)
	out, _ := runBash(t, exec, "echo boom; exit 3")
	require.Contains(t, out, "boom")
	require.NotContains(t, out, "timed out")
}

func TestExecuteCode_BackgroundChildHoldingStdout(t *testing.T) {
	exec := local.New(
		local.WithWorkDir(t.TempDir()),
		local.WithTimeout(20*time.Second),
	)
	out, elapsed := runBash(t, exec, "sleep 30 & echo started")
	require.Less(t, elapsed, 15*time.Second)
	require.Contains(t, out, "started")
	require.Contains(t, out, "background process still held stdout/stderr")
	require.NotContains(t, out, "Error executing")
}

func TestExecuteCode_MaxOutputBytesKeepsHeadAndTail(t *testing.T) {
	exec := local.New(
		local.WithWorkDir(t.TempDir()),
		local.WithTimeout(20*time.Second),
		local.WithMaxOutputBytes(64*1024),
	)
	out, _ := runBash(t, exec,
		"echo FIRST; head -c 1048576 /dev/zero | tr '\\0' x; echo; echo LAST")
	require.Less(t, len(out), 70*1024)
	require.True(t, strings.HasPrefix(out, "FIRST"))
	require.Contains(t, out, "bytes of output omitted")
	require.True(t, strings.HasSuffix(out, "LAST\n"))
}

func TestExecuteCode_UnboundedByDefault(t *testing.T) {
	exec := local.New(
		local.WithWorkDir(t.TempDir()),
		local.WithTimeout(20*time.Second),
	)
	out, _ := runBash(t, exec, "head -c 200000 /dev/zero | tr '\\0' x")
	require.Len(t, out, 200000)
}

func TestRuntime_RunProgram_TimeoutKillsProcessGroup(t *testing.T) {
	rt := local.NewRuntime("")
	ctx := context.Background()
	ws, err := rt.CreateWorkspace(ctx, "rt-pgroup",
		codeexecutor.WorkspacePolicy{})
	require.NoError(t, err)
	defer rt.Cleanup(ctx, ws)

	start := time.Now()
	res, err := rt.RunProgram(ctx, ws, codeexecutor.RunProgramSpec{
		Cmd:     "bash",
		Args:    []string{"-c", "sleep 30 | cat"},
		Timeout: 500 * time.Millisecond,
	})
	require.NoError(t, err)
	require.Less(t, time.Since(start), 10*time.Second)
	require.True(t, res.TimedOut)
}

func TestRuntime_RunProgram_BackgroundChildKeepsExitCode(t *testing.T) {
	rt := local.NewRuntime("")
	ctx := context.Background()
	ws, err := rt.CreateWorkspace(ctx, "rt-bg",
		codeexecutor.WorkspacePolicy{})
	require.NoError(t, err)
	defer rt.Cleanup(ctx, ws)

	start := time.Now()
	res, err := rt.RunProgram(ctx, ws, codeexecutor.RunProgramSpec{
		Cmd:     "bash",
		Args:    []string{"-c", "sleep 30 & echo started; exit 3"},
		Timeout: 20 * time.Second,
	})
	require.NoError(t, err)
	require.Less(t, time.Since(start), 15*time.Second)
	require.Equal(t, 3, res.ExitCode)
	require.Contains(t, res.Stdout, "started")
}

func TestRuntime_InteractiveKillReachesChildren(t *testing.T) {
	for _, tty := range []bool{false, true} {
		t.Run("tty="+strconv.FormatBool(tty), func(t *testing.T) {
			rt := local.NewRuntime("")
			ctx := context.Background()
			ws, err := rt.CreateWorkspace(ctx, "rt-kill",
				codeexecutor.WorkspacePolicy{})
			require.NoError(t, err)
			defer rt.Cleanup(ctx, ws)

			pidFile := filepath.Join(ws.Path, "child.pid")
			sess, err := rt.StartProgram(ctx, ws,
				codeexecutor.InteractiveProgramSpec{
					RunProgramSpec: codeexecutor.RunProgramSpec{
						Cmd: "bash",
						Args: []string{"-c",
							"sleep 300 & echo $! > " + pidFile + "; wait"},
						Timeout: time.Minute,
					},
					TTY: tty,
				})
			require.NoError(t, err)
			defer sess.Close()

			var pid int
			require.Eventually(t, func() bool {
				raw, readErr := os.ReadFile(pidFile)
				if readErr != nil {
					return false
				}
				pid, readErr = strconv.Atoi(strings.TrimSpace(string(raw)))
				return readErr == nil && pid > 0
			}, 5*time.Second, 20*time.Millisecond)

			require.NoError(t, sess.Kill(time.Second))

			require.Eventually(t, func() bool {
				return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
			}, 5*time.Second, 50*time.Millisecond,
				"background child %d survived Kill", pid)
		})
	}
}
