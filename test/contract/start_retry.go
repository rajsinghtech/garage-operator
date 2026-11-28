package contract

import (
	"net"
	"strings"
)

// startNodeAttempts bounds how many times we restart a Garage process after a
// port is stolen between reservation and bind, or after an early exit.
const startNodeAttempts = 5

// isPortCollisionLog reports whether a Garage process log shows a bind failure
// because a port was already taken. Garage panics at src/net/netapp.rs with a
// Rust I/O error; the wording differs slightly across versions.
func isPortCollisionLog(log string) bool {
	lower := strings.ToLower(log)
	return strings.Contains(lower, "addrinuse") ||
		strings.Contains(lower, "address already in use") ||
		strings.Contains(lower, "eaddrinuse")
}

// shouldRetryNodeStart reports whether a failed start should be retried with
// fresh ports. An early process exit is retried even without a collision
// string, because the log may still be incomplete.
func shouldRetryNodeStart(exited bool, log string) bool {
	return exited || isPortCollisionLog(log)
}

// retryNodeStart runs start up to attempts times. start returns (true, err)
// when the caller should try again with fresh ports, and (false, err) for a
// fatal failure.
func retryNodeStart(attempts int, start func() (retry bool, err error)) error {
	if attempts < 1 {
		attempts = 1
	}
	var last error
	for i := 1; i <= attempts; i++ {
		retry, err := start()
		if err == nil {
			return nil
		}
		last = err
		if !retry || i == attempts {
			return err
		}
	}
	return last
}

// reserveLocalPorts holds n unique 127.0.0.1 TCP ports by keeping the
// listeners open. The caller must invoke the returned close function, which
// releases the ports so a process can bind them immediately afterwards.
func reserveLocalPorts(n int) (ports []int, closeFn func(), err error) {
	listeners := make([]net.Listener, 0, n)
	closeFn = func() {
		for _, l := range listeners {
			_ = l.Close()
		}
		listeners = nil
	}
	for i := 0; i < n; i++ {
		var l net.Listener
		l, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closeFn()
			return nil, func() {}, err
		}
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports, closeFn, nil
}
