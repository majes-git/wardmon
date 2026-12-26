package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Der Netzwerkteil läuft nur auf Hilfsrechnern mit netz.json. Netze und SNMP-Zugangsdaten stehen allein dort,
// die Zentrale kann den Agenten nicht dazu bringen, andere Adressen anzusprechen.

type netConfig struct {
	Networks []netip.Prefix   `json:"netze"`
	Exclude  []netip.Prefix   `json:"ausschluss"`
	SNMP     []snmpCredential `json:"snmp"`
	Minutes  int              `json:"suche_minuten"`
}

type port struct {
	Port    int    `json:"port"`
	Info    string `json:"info"` // Begrüßung oder Titel, soweit der Dienst einen nennt
	Expires int64  `json:"expires,omitempty"`
	Cert    string `json:"cert,omitempty"`
	Open    bool   `json:"open"`
}

type device struct {
	IP    string    `json:"ip"`
	MAC   string    `json:"mac"`
	Name  string    `json:"name"`
	Kind  string    `json:"kind"`
	Alive bool      `json:"alive"`
	RTT   float64   `json:"rtt"` // Millisekunden, 0 ohne Antwort auf Ping
	Ports []port    `json:"ports"`
	SNMP  *snmpData `json:"snmp"`
}

type watched struct {
	IP    string `json:"ip"`
	Ports []int  `json:"ports"`
	SNMP  bool   `json:"snmp"`
}

const maxAddresses = 8192

// Dienste, nach denen die Suche fragt. Die ersten fünf dienen auch dazu, stille Geräte zu finden.
var scanPorts = []int{22, 80, 443, 445, 3389, 23, 25, 53, 110, 135, 139, 143, 389, 465, 554, 587, 631, 636, 993, 995, 1883,
	3306, 5060, 5432, 5900, 6443, 8006, 8007, 8080, 8443, 9100}

func netConfigPath() string {
	if runtime.GOOS == "windows" {
		return statePath("netz.json")
	}
	return "/etc/wardmon-agent/netz.json"
}

func readNetConfig() (*netConfig, error) {
	path := netConfigPath()
	s, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && s.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s enthält Zugangsdaten und darf nur für root lesbar sein (chmod 600)", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &netConfig{Minutes: 30}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if n := len(c.addresses()); n == 0 || n > maxAddresses {
		return nil, fmt.Errorf("%s: die Netze umfassen %d Adressen, erlaubt sind 1 bis %d (nur IPv4)", path, n, maxAddresses)
	}
	c.Minutes = max(c.Minutes, 5)
	return c, nil
}

func (c *netConfig) allowed(a netip.Addr) bool {
	in := func(list []netip.Prefix) bool {
		for _, p := range list {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return in(c.Networks) && !in(c.Exclude)
}

func (c *netConfig) addresses() []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, p := range c.Networks {
		if !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		for a := p.Addr(); p.Contains(a) && len(out) <= maxAddresses; a = a.Next() {
			// Netz- und Broadcast-Adresse auslassen
			edge := p.Bits() < 31 && (a == p.Addr() || !p.Contains(a.Next()))
			if !edge && !seen[a] && c.allowed(a) {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// each ruft f für 0 bis n-1 auf, höchstens limit davon gleichzeitig.
func each(n, limit int, f func(int)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, limit)
	for i := range n {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			f(i)
		}()
	}
	wg.Wait()
}

// ping fragt alle Adressen dreimal per ICMP und gibt die Antwortzeiten in Millisekunden zurück.
func ping(ctx context.Context, addrs []string) (map[string]float64, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	id := os.Getpid() & 0xffff
	var mu sync.Mutex
	sent, out := map[string]time.Time{}, map[string]float64{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			m, err := icmp.ParseMessage(1, buf[:n])
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			e, ok := m.Body.(*icmp.Echo)
			if !ok || e.ID != id {
				continue
			}
			mu.Lock()
			if at, ok := sent[from.String()]; ok && out[from.String()] == 0 {
				out[from.String()] = max(float64(time.Since(at).Microseconds())/1000, 0.01)
			}
			mu.Unlock()
		}
	}()
	for round := range 3 {
		for i, a := range addrs {
			mu.Lock()
			skip := out[a] != 0
			if !skip {
				sent[a] = time.Now()
			}
			mu.Unlock()
			if skip {
				continue
			}
			msg, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: round, Data: []byte("monitoring")}}).Marshal(nil)
			conn.WriteTo(msg, &net.IPAddr{IP: net.ParseIP(a)})
			if i%32 == 31 {
				time.Sleep(5 * time.Millisecond) // Kein Paketschwall ins Netz
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	conn.SetReadDeadline(time.Now())
	<-done
	return out, nil
}

// knock prüft einen Port. alive ist auch wahr, wenn das Gerät die Verbindung ablehnt.
func knock(ctx context.Context, ip string, p int, timeout time.Duration) (open, alive bool) {
	c, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(p)))
	if err == nil {
		c.Close()
		return true, true
	}
	return false, isRefused(err)
}

func arpTable() map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return out
	}
	for _, l := range lines(string(raw))[1:] {
		// IP, Typ, Flags, MAC, Maske, Schnittstelle. Flag 0x2: Das Gerät hat geantwortet.
		if w := strings.Fields(l); len(w) == 6 && w[2] != "0x0" && w[3] != "00:00:00:00:00:00" {
			out[w[0]] = strings.ToLower(w[3])
		}
	}
	return out
}

func clean(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == 0xfffd {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " "))), " ")
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// inspect liest, was der Dienst von sich aus verrät: Begrüßung, Seitentitel und Zertifikat.
func inspect(ctx context.Context, ip string, p int) port {
	out := port{Port: p, Open: true}
	addr := net.JoinHostPort(ip, fmt.Sprint(p))
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	var c net.Conn
	var err error
	if isTLSPort(p) {
		// Das Zertifikat wird nur gelesen, nicht für eine vertrauliche Verbindung gebraucht.
		t := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
		c, err = t.DialContext(ctx, "tcp", addr)
		if err == nil {
			leaf := c.(*tls.Conn).ConnectionState().PeerCertificates[0]
			out.Expires, out.Cert = leaf.NotAfter.Unix(), clean(leaf.Subject.CommonName)
			if out.Cert == "" && len(leaf.DNSNames) > 0 {
				out.Cert = clean(leaf.DNSNames[0])
			}
		}
	} else {
		c, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return out
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	switch p {
	case 80, 443, 631, 8006, 8007, 8080, 8443:
		fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: wardmon-agent\r\n\r\n", ip)
		page, _ := io.ReadAll(io.LimitReader(c, 32<<10))
		if m := titleTag.FindSubmatch(page); m != nil {
			out.Info = clean(string(m[1]))
		}
		if out.Info == "" {
			for sc := bufio.NewScanner(strings.NewReader(string(page))); sc.Scan() && sc.Text() != ""; {
				if k, v, _ := strings.Cut(sc.Text(), ":"); strings.EqualFold(k, "server") {
					out.Info = clean(v)
				}
			}
		}
	case 21, 22, 25, 110, 143, 465, 587, 993, 995:
		line, _ := bufio.NewReader(io.LimitReader(c, 500)).ReadString('\n')
		out.Info = clean(line)
	}
	return out
}

func isTLSPort(p int) bool {
	switch p {
	case 443, 465, 636, 993, 995, 6443, 8006, 8007, 8443:
		return true
	}
	return false
}

// guess schätzt die Art des Geräts. Der Mensch entscheidet bei der Freigabe.
func guess(d *device) string {
	open := map[int]string{}
	for _, p := range d.Ports {
		open[p.Port] = p.Info
	}
	has := func(p int) bool { _, ok := open[p]; return ok }
	if d.SNMP != nil {
		text := strings.ToLower(d.SNMP.Descr)
		for _, w := range []string{"printer", "laserjet", "jetdirect"} {
			if strings.Contains(text, w) {
				return "Drucker"
			}
		}
		for _, w := range []string{"switch", "router", "firewall", "cisco", "aruba", "procurve", "mikrotik", "routeros", "juniper",
			"fortigate", "pfsense", "opnsense", "ubiquiti", "edgeos", "sophos", "lancom", "netgear", "tp-link"} {
			if strings.Contains(text, w) {
				return "Netzwerkgerät"
			}
		}
	}
	switch ssh := strings.ToLower(open[22]); {
	case has(9100) || has(631) && !has(22):
		return "Drucker"
	case has(8006):
		return "Proxmox-Server"
	case has(3389) || has(135):
		return "Windows"
	case strings.Contains(ssh, "debian"), strings.Contains(ssh, "ubuntu"), strings.Contains(ssh, "openssh"):
		return "Linux oder Unix"
	case has(554):
		return "Kamera"
	case d.SNMP != nil:
		return "Gerät mit SNMP"
	case has(80) || has(443) || has(8080) || has(8443):
		return "Gerät mit Weboberfläche"
	}
	return "Unbekannt"
}

type scanner struct {
	conf  *netConfig
	mu    sync.Mutex
	found []device // Ergebnis der letzten Suche, nil vor der ersten
	snmp  *snmpPoller
}

func newScanner(c *netConfig) *scanner { return &scanner{conf: c, snmp: newPoller(c.SNMP)} }

// discover sucht alle Geräte in den eigenen Netzen.
func (s *scanner) discover(ctx context.Context) ([]device, error) {
	addrs := s.conf.addresses()
	ips := make([]string, len(addrs))
	for i, a := range addrs {
		ips[i] = a.String()
	}
	rtt, err := ping(ctx, ips)
	if err != nil {
		log.Print("Ping geht nicht, suche nur über Ports: ", err)
		rtt = map[string]float64{}
	}
	alive := make([]bool, len(ips))
	each(len(ips), 128, func(i int) {
		alive[i] = rtt[ips[i]] > 0
		for _, p := range scanPorts[:5] {
			if alive[i] || ctx.Err() != nil {
				return
			}
			_, alive[i] = knock(ctx, ips[i], p, 700*time.Millisecond)
		}
	})
	arp := arpTable()
	var devices []device
	for i, ip := range ips {
		if alive[i] || arp[ip] != "" {
			devices = append(devices, device{IP: ip, MAC: arp[ip], Alive: true, RTT: rtt[ip], Ports: []port{}})
		}
	}
	each(len(devices), 16, func(i int) {
		d := &devices[i]
		open := make([]bool, len(scanPorts))
		each(len(scanPorts), 8, func(k int) { open[k], _ = knock(ctx, d.IP, scanPorts[k], time.Second) })
		for k, p := range scanPorts {
			if open[k] {
				d.Ports = append(d.Ports, inspect(ctx, d.IP, p))
			}
		}
		sort.Slice(d.Ports, func(a, b int) bool { return d.Ports[a].Port < d.Ports[b].Port })
		d.SNMP = s.snmp.identify(d.IP)
		if d.SNMP != nil {
			d.Name = d.SNMP.Name
		}
		lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if names, err := net.DefaultResolver.LookupAddr(lookup, d.IP); err == nil && len(names) > 0 {
			d.Name = clean(strings.TrimSuffix(names[0], "."))
		}
		d.Kind = guess(d)
	})
	return devices, ctx.Err()
}

// check prüft die freigegebenen Geräte.
func (s *scanner) check(ctx context.Context, list []watched) []device {
	var valid []watched
	for _, w := range list {
		if a, err := netip.ParseAddr(w.IP); err == nil && s.conf.allowed(a) {
			valid = append(valid, w)
		}
	}
	ips := make([]string, len(valid))
	for i, w := range valid {
		ips[i] = w.IP
	}
	out := make([]device, len(valid))
	if len(valid) == 0 {
		return out
	}
	rtt, err := ping(ctx, ips)
	if err != nil {
		rtt = map[string]float64{}
	}
	each(len(valid), 64, func(i int) {
		w, d := valid[i], &out[i]
		*d = device{IP: w.IP, RTT: rtt[w.IP], Alive: rtt[w.IP] > 0, Ports: []port{}}
		probe := w.Ports
		if len(probe) == 0 && !d.Alive {
			probe = scanPorts[:5]
		}
		for _, p := range probe {
			open, alive := knock(ctx, w.IP, p, 3*time.Second)
			d.Alive = d.Alive || alive
			switch {
			case len(w.Ports) == 0:
			case open && isTLSPort(p):
				d.Ports = append(d.Ports, inspect(ctx, w.IP, p))
			default:
				d.Ports = append(d.Ports, port{Port: p, Open: open})
			}
		}
		if w.SNMP {
			d.SNMP = s.snmp.poll(w.IP)
			d.Alive = d.Alive || d.SNMP != nil
		}
	})
	arp := arpTable()
	for i := range out {
		out[i].MAC = arp[out[i].IP]
	}
	return out
}

type netReport struct {
	Found   []device `json:"found"` // null: noch keine Suche abgeschlossen
	Devices []device `json:"devices"`
}

// watchNetwork läuft neben dem normalen Bericht. send schickt an die Zentrale und liefert die freigegebenen Geräte.
func watchNetwork(ctx context.Context, send func(netReport) ([]watched, error)) {
	conf, err := readNetConfig()
	if err != nil {
		log.Print("Netzwerkteil ist aus: ", err)
		return
	}
	if conf == nil {
		return
	}
	s := newScanner(conf)
	log.Printf("Netzwerkteil überwacht %d Adressen", len(conf.addresses()))
	go func() {
		for ctx.Err() == nil {
			start := time.Now()
			if found, err := s.discover(ctx); err == nil {
				s.mu.Lock()
				s.found = found
				s.mu.Unlock()
				log.Printf("Suche fertig: %d Geräte in %.0f s", len(found), time.Since(start).Seconds())
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(conf.Minutes) * time.Minute):
			}
		}
	}()
	var list []watched
	var last string
	for {
		start := time.Now()
		r := netReport{Devices: s.check(ctx, list)}
		s.mu.Lock()
		r.Found = s.found
		s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		next, err := send(r)
		text := ""
		if err == nil {
			list = next
		} else {
			text = "Netzwerkbericht: " + err.Error()
		}
		if text != last && text != "" {
			log.Print(text)
		}
		last = text
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(interval-time.Since(start), 5*time.Second)):
		}
	}
}
