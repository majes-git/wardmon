package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	binary   = "/usr/local/bin/wardmon-agent"
	unitPath = "/etc/systemd/system/wardmon-agent.service"
	unit     = `[Unit]
Description=Wardmon-Agent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + binary + ` run
Restart=always
RestartSec=10
# Der Agent liest nur. Schreiben darf er allein in sein eigenes Verzeichnis.
StateDirectory=wardmon-agent
StateDirectoryMode=0700
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
MemoryMax=512M

[Install]
WantedBy=multi-user.target
`
)

func stateDir() string { return "/var/lib/wardmon-agent" }

func defaultRole() string { return "server" }

func fullHostname() string {
	h, _ := os.Hostname()
	if !strings.Contains(h, ".") {
		if out, err := exec.Command("hostname", "-f").Output(); err == nil {
			if f := strings.TrimSpace(string(out)); strings.HasPrefix(f, h+".") && !strings.HasSuffix(f, ".localdomain") {
				return strings.ToLower(f)
			}
		}
	}
	return strings.ToLower(h)
}

func ignoredMount(path string) bool {
	for _, p := range []string{"/snap/", "/run/", "/media/", "/var/lib/docker/", "/var/lib/containers/", "/var/lib/kubelet/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	// In Containern liegen einzelne Dateien wie /etc/hosts als Mount vor.
	s, err := os.Stat(path)
	return err != nil || !s.IsDir()
}

func failedServices(ctx context.Context) ([]string, error) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil, nil
	}
	out, _, err := command(ctx, "systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, l := range lines(out) {
		names = append(names, strings.Fields(l)[0])
	}
	return names, nil
}

func rebootPending(ctx context.Context) bool {
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		return true
	}
	if path, err := exec.LookPath("needs-restarting"); err == nil {
		_, code, _ := command(ctx, path, "-r")
		return code == 1
	}
	return false
}

var aptLine = regexp.MustCompile(`^Inst (\S+) (?:\[\S+\] )?\((.*)\)`)

func parseApt(out string) *updates {
	var security, other []string
	for _, l := range lines(out) {
		m := aptLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if strings.Contains(m[2], "-Security") || strings.Contains(m[2], "-security") {
			security = append(security, m[1])
		} else {
			other = append(other, m[1])
		}
	}
	return summary(security, other)
}

var rpmName = regexp.MustCompile(`^(\S+)\.(?:noarch|x86_64|aarch64|i[36]86|ppc64le|s390x)$`)

// parseDnf liest "dnf check-update" und die Liste der Sicherheitsupdates.
func parseDnf(all, security string) *updates {
	var sec, other []string
	critical := map[string]bool{}
	for _, l := range lines(security) {
		// Letzte Spalte: name-version-release.arch
		w := strings.Fields(l)
		nevra := w[len(w)-1]
		if p := strings.Split(nevra, "-"); len(p) > 2 {
			critical[strings.Join(p[:len(p)-2], "-")] = true
		}
	}
	for _, l := range lines(all) {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		w := strings.Fields(l)
		if len(w) != 3 {
			continue
		}
		if m := rpmName.FindStringSubmatch(w[0]); m != nil && critical[m[1]] {
			sec = append(sec, m[1])
		} else if m != nil {
			other = append(other, m[1])
		}
	}
	return summary(sec, other)
}

// aptListsFresh meldet veraltete Paketlisten, denn mit ihnen sähe ein ungepflegtes System aktuell aus.
func aptListsFresh() error {
	var newest time.Time
	for _, p := range []string{"/var/lib/apt/lists", "/var/lib/apt/lists/partial", "/var/lib/apt/periodic/update-success-stamp"} {
		if s, err := os.Stat(p); err == nil && s.ModTime().After(newest) {
			newest = s.ModTime()
		}
	}
	if time.Since(newest) > 7*24*time.Hour {
		return errors.New("die Paketlisten sind seit mehr als 7 Tagen nicht aktualisiert (apt update)")
	}
	return nil
}

func findUpdates(ctx context.Context) (*updates, error) {
	if _, err := exec.LookPath("apt-get"); err == nil {
		// Rechnet nur mit den vorhandenen Paketlisten, die aktualisiert das System selbst.
		out, _, err := command(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
		if err == nil {
			err = aptListsFresh()
		}
		return parseApt(out), err
	}
	for _, tool := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		// Eigener Cache, weil der Agent nicht ins System schreiben darf
		cache := "--setopt=cachedir=" + statePath("dnf")
		all, code, err := command(ctx, tool, "-q", cache, "check-update")
		if code == 100 { // heißt: es gibt Updates
			err = nil
		}
		security, _, e := command(ctx, tool, "-q", cache, "updateinfo", "list", "--security")
		return parseDnf(all, security), errors.Join(err, e)
	}
	return nil, nil
}

func installService() error {
	if err := installBinary(binary); err != nil {
		return err
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("kein systemd gefunden, bitte 'wardmon-agent run' selbst als Dienst einrichten")
	}
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "wardmon-agent"}, {"restart", "wardmon-agent"}} {
		if _, _, err := command(context.Background(), "systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}

func removeService() error {
	command(context.Background(), "systemctl", "disable", "--now", "wardmon-agent")
	os.Remove(unitPath)
	command(context.Background(), "systemctl", "daemon-reload")
	if err := os.Remove(binary); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
