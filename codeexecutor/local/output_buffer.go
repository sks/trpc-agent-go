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

import "fmt"

// headTailBuffer is an io.Writer that keeps at most limit bytes: the first
// half verbatim and the most recent half in a ring, counting what was dropped
// in between. It bounds memory for commands that print without end (`yes`,
// `cat /dev/urandom`) while keeping the tail, where errors usually are.
type headTailBuffer struct {
	limit   int
	head    []byte
	tail    []byte
	tailPos int
	dropped int64
}

func newHeadTailBuffer(limit int) *headTailBuffer {
	return &headTailBuffer{limit: limit}
}

// Write never fails.
func (b *headTailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	half := b.limit / 2
	if room := half - len(b.head); room > 0 {
		take := min(room, len(p))
		b.head = append(b.head, p[:take]...)
		p = p[take:]
	}
	for len(p) > 0 {
		if len(b.tail) < half {
			take := min(half-len(b.tail), len(p))
			b.tail = append(b.tail, p[:take]...)
			p = p[take:]
			continue
		}
		take := min(half-b.tailPos, len(p))
		copy(b.tail[b.tailPos:], p[:take])
		b.tailPos = (b.tailPos + take) % half
		b.dropped += int64(take)
		p = p[take:]
	}
	return n, nil
}

// String returns the kept bytes in write order, with a marker where bytes
// were dropped.
func (b *headTailBuffer) String() string {
	tail := append(append([]byte(nil), b.tail[b.tailPos:]...), b.tail[:b.tailPos]...)
	if b.dropped == 0 {
		return string(b.head) + string(tail)
	}
	return fmt.Sprintf("%s\n... [%d bytes of output omitted] ...\n%s", b.head, b.dropped, tail)
}
