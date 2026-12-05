package main

import (
	"strings"
	"testing"
	"time"
)

func TestDDoSRequestWindowThresholdAndExpiry(t *testing.T) {
	window := ddosRequestWindow{}
	now := time.Unix(100, 0)

	for i := 0; i < 3; i++ {
		if window.Exceeded(3, 3, now) {
			t.Fatalf("request %d exceeded the threshold before it was crossed", i+1)
		}
	}
	if !window.Exceeded(3, 3, now) {
		t.Fatal("request above the threshold was not detected")
	}

	if window.Exceeded(3, 3, now.Add(3*time.Second)) {
		t.Fatal("expired requests still count toward the threshold")
	}
}

func TestDDoSRequestWindowResetsWhenWindowChanges(t *testing.T) {
	window := ddosRequestWindow{}
	now := time.Unix(200, 0)

	if window.Exceeded(1, 10, now) {
		t.Fatal("first request exceeded the threshold")
	}
	if !window.Exceeded(1, 10, now) {
		t.Fatal("second request did not exceed the threshold")
	}
	if window.Exceeded(1, 20, now) {
		t.Fatal("changing the window did not reset its request count")
	}
}

func TestValidNtfyTopic(t *testing.T) {
	for _, topic := range []string{"private_topic-42", "Abc123"} {
		if !validNtfyTopic(topic) {
			t.Errorf("valid topic %q was rejected", topic)
		}
	}
	for _, topic := range []string{"", "topic/name", "topic name", strings.Repeat("a", 65)} {
		if validNtfyTopic(topic) {
			t.Errorf("invalid topic %q was accepted", topic)
		}
	}
}
