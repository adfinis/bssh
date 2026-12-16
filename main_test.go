package main

import (
	"bytes"
	"testing"
)

func TestOTPWatcherKeepsABoundedTail(t *testing.T) {
	w := &otpWatcher{}
	chunk := bytes.Repeat([]byte("x"), 4096)
	for range 256 {
		if w.Write(chunk) {
			t.Fatal("the prompt was seen in output that does not hold it")
		}
		if len(w.tail) > len(otpPrompt)-1 {
			t.Fatalf("the watcher kept %d bytes of output", len(w.tail))
		}
	}
}

func TestOTPWatcherFindsAPromptAfterALongStream(t *testing.T) {
	w := &otpWatcher{}
	chunk := bytes.Repeat([]byte("x"), 4096)
	for range 256 {
		w.Write(chunk)
	}
	if !w.Write([]byte("Verification code: ")) {
		t.Fatal("the prompt at the end of a long stream was not seen")
	}
}

func TestOTPWatcherFindsAPromptSplitAcrossWrites(t *testing.T) {
	w := &otpWatcher{}
	if w.Write([]byte("banner\nVerification co")) {
		t.Fatal("the prompt was seen before it was complete")
	}
	if !w.Write([]byte("de: ")) {
		t.Fatal("the prompt split across two writes was not seen")
	}
}
