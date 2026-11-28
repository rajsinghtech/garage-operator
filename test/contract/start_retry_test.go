package contract

import (
	"errors"
	"strings"
	"testing"
)

func TestIsPortCollisionLog(t *testing.T) {
	tests := []struct {
		name string
		log  string
		want bool
	}{
		{
			name: "rust debug AddrInUse",
			log:  "thread 'main' panicked at src/net/netapp.rs:235: Os { code: 98, AddrInUse }",
			want: true,
		},
		{
			name: "full rust io error",
			log:  `Os { code: 98, kind: AddrInUse, message: "Address already in use" }`,
			want: true,
		},
		{
			name: "os error message",
			log:  "bind failed: Address already in use (os error 98)",
			want: true,
		},
		{
			name: "EADDRINUSE",
			log:  "listen tcp 127.0.0.1:3901: bind: EADDRINUSE",
			want: true,
		},
		{
			name: "unrelated panic",
			log:  "thread 'main' panicked at src/net/netapp.rs:235: other error",
			want: false,
		},
		{name: "empty", log: "", want: false},
		{name: "ready log", log: "Garage started successfully", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPortCollisionLog(tt.log); got != tt.want {
				t.Fatalf("isPortCollisionLog(%q) = %v, want %v", tt.log, got, tt.want)
			}
		})
	}
}

func TestShouldRetryNodeStart(t *testing.T) {
	if !shouldRetryNodeStart(true, "") {
		t.Fatal("early exit should retry even without a collision string")
	}
	if !shouldRetryNodeStart(false, "Os { code: 98, AddrInUse }") {
		t.Fatal("AddrInUse in the log should retry even if the process is still running")
	}
	if shouldRetryNodeStart(false, "still starting") {
		t.Fatal("a live process with no collision should not retry")
	}
}

func TestRetryNodeStartSucceedsAfterCollisions(t *testing.T) {
	var tries int
	err := retryNodeStart(startNodeAttempts, func() (bool, error) {
		tries++
		if tries < 3 {
			return true, errors.New("address already in use")
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tries != 3 {
		t.Fatalf("tries = %d, want 3", tries)
	}
}

func TestRetryNodeStartStopsOnFatalError(t *testing.T) {
	var tries int
	want := errors.New("bad config")
	err := retryNodeStart(startNodeAttempts, func() (bool, error) {
		tries++
		return false, want
	})
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if tries != 1 {
		t.Fatalf("tries = %d, want 1", tries)
	}
}

func TestRetryNodeStartGivesUp(t *testing.T) {
	var tries int
	err := retryNodeStart(3, func() (bool, error) {
		tries++
		return true, errors.New("address already in use")
	})
	if err == nil {
		t.Fatal("expected exhaustion error")
	}
	if tries != 3 {
		t.Fatalf("tries = %d, want 3", tries)
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("err = %v", err)
	}
}

func TestReserveLocalPortsAreUnique(t *testing.T) {
	ports, closeFn, err := reserveLocalPorts(6)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	seen := map[int]struct{}{}
	for _, p := range ports {
		if p <= 0 {
			t.Fatalf("invalid port %d", p)
		}
		if _, ok := seen[p]; ok {
			t.Fatalf("duplicate reserved port %d", p)
		}
		seen[p] = struct{}{}
	}
}
