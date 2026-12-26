package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

type info struct {
	Hostname string   `json:"hostname"`
	Address  string   `json:"address"`
	IPs      []string `json:"ips"`
	MACs     []string `json:"macs"`
	OS       string   `json:"os"`
	Platform string   `json:"platform"`
	Version  string   `json:"version"`
	Kernel   string   `json:"kernel"`
	Arch     string   `json:"arch"`
	Agent    string   `json:"agent"`
}

type filesystem struct {
	Path  string `json:"path"`
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
	Free  uint64 `json:"free"`
	// Anteil belegter Inodes in Prozent, 0 wo es keine gibt
	Inodes float64 `json:"inodes"`
}

type container struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
}

type updates struct {
	Checked  int64    `json:"checked"`
	Total    int      `json:"total"`
	Security int      `json:"security"` // -1: das System unterscheidet nicht
	Names    []string `json:"names"`    // Sicherheitsupdates zuerst, höchstens 20
	Error    string   `json:"error,omitempty"`
}

type report struct {
	Time        int64        `json:"time"`
	Info        info         `json:"info"`
	Uptime      uint64       `json:"uptime"`
	CPU         float64      `json:"cpu"` // Auslastung seit dem letzten Bericht in Prozent
	MemTotal    uint64       `json:"mem_total"`
	MemUsed     uint64       `json:"mem_used"`
	Filesystems []filesystem `json:"filesystems"`
	Failed      []string     `json:"failed"`  // fehlgeschlagene Dienste
	Docker      []container  `json:"docker"`  // null: kein Docker
	Reboot      bool         `json:"reboot"`  // Neustart steht aus
	Updates     *updates     `json:"updates"` // null: noch nicht geprüft
	Errors      []string     `json:"errors"`  // Teile, die sich nicht erheben ließen
}

type collector struct {
	mu      sync.Mutex
	updates *updates
	busy    bool
	next    time.Time
}

func newCollector() *collector {
	cpu.Percent(0, false) // Startwert für die erste Messung
	return &collector{}
}

func (c *collector) collect(ctx context.Context, wait bool) report {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	r := report{Time: time.Now().Unix(), Failed: []string{}, Errors: []string{}, Filesystems: []filesystem{}}
	fail := func(what string, err error) {
		if err != nil {
			r.Errors = append(r.Errors, what+": "+err.Error())
		}
	}
	var err error
	if wait {
		r.Info = identity("")
		time.Sleep(time.Second)
	}
	r.Uptime, err = host.UptimeWithContext(ctx)
	fail("Laufzeit", err)
	if p, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(p) == 1 {
		r.CPU = p[0]
	} else {
		fail("CPU", err)
	}
	if m, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		r.MemTotal, r.MemUsed = m.Total, m.Total-m.Available
	} else {
		fail("Arbeitsspeicher", err)
	}
	r.Filesystems, err = filesystems(ctx)
	fail("Dateisysteme", err)
	if failed, err := failedServices(ctx); err == nil {
		r.Failed = append(r.Failed, failed...)
	} else {
		fail("Dienste", err)
	}
	r.Docker, err = containers(ctx)
	fail("Docker", err)
	r.Reboot = rebootPending(ctx)
	r.Updates = c.pendingUpdates(wait)
	return r
}

// pendingUpdates sucht im Hintergrund alle vier Stunden nach Updates, weil das Minuten dauern kann.
func (c *collector) pendingUpdates(wait bool) *updates {
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		u, err := findUpdates(ctx)
		if u != nil {
			sort.Strings(u.Names)
			if err != nil {
				u.Error = err.Error()
			}
			u.Checked = time.Now().Unix()
		}
		c.mu.Lock()
		c.updates, c.busy, c.next = u, false, time.Now().Add(4*time.Hour)
		c.mu.Unlock()
	}
	c.mu.Lock()
	start := !c.busy && time.Now().After(c.next)
	c.busy = c.busy || start
	c.mu.Unlock()
	if start && wait {
		run()
	} else if start {
		go run()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updates
}

var virtualInterfaces = []string{"lo", "docker", "br-", "veth", "virbr", "tap", "fwbr", "fwpr", "fwln", "cni", "flannel",
	"cali", "utun", "awdl", "llw", "bridge", "vEthernet"}

func identity(server string) info {
	i := info{OS: runtime.GOOS, Arch: runtime.GOARCH, Agent: version, IPs: []string{}, MACs: []string{}}
	i.Hostname = fullHostname()
	if h, err := host.Info(); err == nil {
		i.Platform, i.Version, i.Kernel = h.Platform, h.PlatformVersion, h.KernelVersion
	}
	interfaces, _ := net.Interfaces()
next:
	for _, n := range interfaces {
		if n.Flags&net.FlagUp == 0 || n.Flags&net.FlagLoopback != 0 {
			continue
		}
		for _, p := range virtualInterfaces {
			if strings.HasPrefix(n.Name, p) {
				continue next
			}
		}
		addrs, _ := n.Addrs()
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.IsGlobalUnicast() {
				i.IPs = append(i.IPs, ip.IP.String())
			}
		}
		if m := n.HardwareAddr.String(); m != "" {
			i.MACs = append(i.MACs, m)
		}
	}
	// Die Adresse, mit der das System die Zentrale erreicht. UDP verschickt dabei noch nichts.
	if c, err := net.Dial("udp", server); server != "" && err == nil {
		i.Address = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	return i
}

var realFilesystems = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"apfs": true, "hfs": true, "ntfs": true, "refs": true, "f2fs": true, "jfs": true, "bcachefs": true}

func filesystems(ctx context.Context) ([]filesystem, error) {
	parts, err := disk.PartitionsWithContext(ctx, true)
	if err != nil {
		return []filesystem{}, err
	}
	sort.Slice(parts, func(a, b int) bool { return len(parts[a].Mountpoint) < len(parts[b].Mountpoint) })
	seen := map[string]bool{}
	out := []filesystem{}
	for _, p := range parts {
		if p.Fstype == "zfs" {
			p.Device, _, _ = strings.Cut(p.Device, "/") // Die Datasets eines Pools teilen sich den Platz
		}
		if !realFilesystems[strings.ToLower(p.Fstype)] || seen[p.Device] || ignoredMount(p.Mountpoint) {
			continue
		}
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		seen[p.Device] = true
		out = append(out, filesystem{p.Mountpoint, u.Total, u.Used, u.Free, u.InodesUsedPercent})
	}
	return out, nil
}

func containers(ctx context.Context) ([]container, error) {
	dial := dockerDialer()
	if dial == nil {
		return nil, nil
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://docker/containers/json?all=1", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw []struct {
		Names                []string
		Image, State, Status string
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := []container{}
	for _, c := range raw {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, container{name, c.Image, c.State, c.Status})
	}
	return out, nil
}

// command führt ein Programm des Betriebssystems mit englischer Ausgabe aus.
func command(ctx context.Context, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if e, ok := err.(*exec.ExitError); ok {
		return out.String(), e.ExitCode(), &commandError{name, strings.TrimSpace(errOut.String()), e}
	}
	return out.String(), 0, err
}

type commandError struct {
	name, text string
	err        error
}

func (e *commandError) Error() string {
	text := e.text
	if len(text) > 200 {
		text = text[:200]
	}
	return e.name + ": " + e.err.Error() + " " + text
}

func lines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// summary zählt die Updates und nennt höchstens 20 davon, Sicherheitsupdates zuerst.
func summary(security, other []string) *updates {
	u := &updates{Total: len(security) + len(other), Security: len(security)}
	u.Names = append(append([]string{}, security...), other...)
	if len(u.Names) > 20 {
		u.Names = u.Names[:20]
	}
	return u
}
