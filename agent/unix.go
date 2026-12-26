//go:build !windows

package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
)

func makeStateDir() error { return os.MkdirAll(stateDir(), 0o700) }

func runService() error { return runForeground() }

func dockerDialer() func(context.Context) (net.Conn, error) {
	const path = "/var/run/docker.sock"
	if s, err := os.Stat(path); err != nil || s.Mode()&os.ModeSocket == 0 {
		return nil
	}
	return func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", path) }
}

// searchDomains nennt die Domains, in denen der SRV-Record stehen kann.
func searchDomains() []string {
	var out []string
	if _, d, ok := strings.Cut(fullHostname(), "."); ok {
		out = append(out, d)
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return out
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if w := strings.Fields(sc.Text()); len(w) > 1 && (w[0] == "search" || w[0] == "domain") {
			for _, d := range w[1:] {
				if d = strings.Trim(d, "."); d != "" {
					out = append(out, d)
				}
			}
		}
	}
	return out
}

// installBinary kopiert das laufende Programm an seinen festen Platz.
func installBinary(target string) error {
	self, err := os.Executable()
	if err != nil || self == target {
		return err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	// Erst daneben schreiben: Ein laufendes Programm lässt sich nicht überschreiben, aber ersetzen.
	if err := os.WriteFile(target+".neu", data, 0o755); err != nil {
		return err
	}
	return os.Rename(target+".neu", target)
}

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
