package main

import (
	"context"
	"os"
	"regexp"
	"strings"
)

const (
	binary = "/usr/local/bin/wardmon-agent"
	label  = "wardmon-agent"
	plist  = "/Library/LaunchDaemons/" + label + ".plist"
	job    = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array><string>` + binary + `</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardErrorPath</key><string>/var/log/wardmon-agent.log</string>
</dict></plist>
`
)

func stateDir() string { return "/Library/Application Support/wardmon-agent" }

func defaultRole() string { return "client" }

func fullHostname() string {
	h, _ := os.Hostname()
	return strings.ToLower(strings.TrimSuffix(h, ".local"))
}

// Das System liegt auf mehreren Volumes desselben Containers, die sich den Platz teilen. "/" genügt.
func ignoredMount(path string) bool {
	return strings.HasPrefix(path, "/System/Volumes/") || strings.HasPrefix(path, "/private/") ||
		strings.HasPrefix(path, "/Volumes/")
}

func failedServices(ctx context.Context) ([]string, error) { return nil, nil }

func rebootPending(ctx context.Context) bool { return false }

var labelLine = regexp.MustCompile(`^\* Label: (.+)$`)

func parseSoftwareUpdate(out string) *updates {
	var names []string
	for _, l := range lines(out) {
		if m := labelLine.FindStringSubmatch(l); m != nil {
			names = append(names, m[1])
		}
	}
	u := summary(nil, names)
	u.Security = -1
	return u
}

func findUpdates(ctx context.Context) (*updates, error) {
	out, _, err := command(ctx, "softwareupdate", "--list")
	return parseSoftwareUpdate(out), err
}

func installService() error {
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	if err := installBinary(binary); err != nil {
		return err
	}
	if err := os.WriteFile(plist, []byte(job), 0o644); err != nil {
		return err
	}
	command(context.Background(), "launchctl", "bootout", "system/"+label)
	_, _, err := command(context.Background(), "launchctl", "bootstrap", "system", plist)
	return err
}

func removeService() error {
	command(context.Background(), "launchctl", "bootout", "system/"+label)
	os.Remove(plist)
	if err := os.Remove(binary); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
