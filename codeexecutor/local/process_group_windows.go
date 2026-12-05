//go:build windows

//
// Tencent is pleased to support the open source community by making
// trpc-agent-go available.
//
// Copyright (C) 2025 Tencent.  All rights reserved.
//
// trpc-agent-go is licensed under the Apache License Version 2.0.
//
//

package local

import "os/exec"

// setProcessGroup is a no-op on Windows; the default Cancel (kill the child)
// plus WaitDelay still bound the call.
func setProcessGroup(*exec.Cmd) {}

// clearProcessGroupForPTY is a no-op on Windows, which has no PTY support here.
func clearProcessGroupForPTY(*exec.Cmd) {}

// terminateProcessGroup is a no-op on Windows, which has no SIGTERM.
func terminateProcessGroup(*exec.Cmd) error { return nil }

// killProcessGroup kills the direct child on Windows.
func killProcessGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
