package main

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

type snmpCredential struct {
	Community string `json:"community,omitempty"` // SNMPv2c, unverschlüsselt
	User      string `json:"benutzer,omitempty"`  // SNMPv3
	Auth      string `json:"auth,omitempty"`      // SHA256 (Vorgabe), SHA512, SHA, MD5
	AuthPass  string `json:"auth_passwort,omitempty"`
	Priv      string `json:"priv,omitempty"` // AES (Vorgabe), AES256, DES
	PrivPass  string `json:"priv_passwort,omitempty"`
}

type iface struct {
	Index  int     `json:"index"`
	Name   string  `json:"name"`
	Alias  string  `json:"alias"` // Beschreibung, die jemand am Gerät eingetragen hat
	Admin  bool    `json:"admin"`
	Up     bool    `json:"up"`
	Speed  uint64  `json:"speed"` // Mbit/s
	In     float64 `json:"in"`    // Bit/s, -1 solange der Vergleichswert fehlt
	Out    float64 `json:"out"`
	Errors float64 `json:"errors"` // Fehler je Sekunde
}

type snmpData struct {
	Name       string  `json:"name"`
	Descr      string  `json:"descr"`
	Uptime     uint64  `json:"uptime"`
	Interfaces []iface `json:"interfaces"`
}

type counters struct {
	at              time.Time
	in, out, errors uint64
}

type snmpPoller struct {
	creds []snmpCredential
	mu    sync.Mutex
	works map[string]int // Adresse -> Zugang, der dort zuletzt ging
	last  map[string]map[int]counters
}

func newPoller(c []snmpCredential) *snmpPoller {
	return &snmpPoller{creds: c, works: map[string]int{}, last: map[string]map[int]counters{}}
}

func (c snmpCredential) client(ip string) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{Target: ip, Port: 161, Timeout: 2 * time.Second, Retries: 1, MaxOids: gosnmp.MaxOids, MaxRepetitions: 20}
	if c.User == "" {
		g.Version, g.Community = gosnmp.Version2c, c.Community
		return g, nil
	}
	auth := map[string]gosnmp.SnmpV3AuthProtocol{"": gosnmp.SHA256, "SHA256": gosnmp.SHA256, "SHA512": gosnmp.SHA512,
		"SHA": gosnmp.SHA, "MD5": gosnmp.MD5}
	priv := map[string]gosnmp.SnmpV3PrivProtocol{"": gosnmp.AES, "AES": gosnmp.AES, "AES256": gosnmp.AES256, "DES": gosnmp.DES}
	a, ok1 := auth[strings.ToUpper(c.Auth)]
	p, ok2 := priv[strings.ToUpper(c.Priv)]
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("unbekanntes Verfahren %q oder %q", c.Auth, c.Priv)
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: c.User}
	g.Version, g.SecurityModel, g.MsgFlags, g.SecurityParameters = gosnmp.Version3, gosnmp.UserSecurityModel, gosnmp.NoAuthNoPriv, usm
	if c.AuthPass != "" {
		g.MsgFlags, usm.AuthenticationProtocol, usm.AuthenticationPassphrase = gosnmp.AuthNoPriv, a, c.AuthPass
		if c.PrivPass != "" {
			g.MsgFlags, usm.PrivacyProtocol, usm.PrivacyPassphrase = gosnmp.AuthPriv, p, c.PrivPass
		}
	}
	return g, nil
}

// connect probiert zuerst den Zugang, der bei diesem Gerät zuletzt ging.
func (s *snmpPoller) connect(ip string) (*gosnmp.GoSNMP, *snmpData) {
	s.mu.Lock()
	first, known := s.works[ip]
	s.mu.Unlock()
	order := []int{}
	if known {
		order = append(order, first)
	}
	for i := range s.creds {
		if !known || i != first {
			order = append(order, i)
		}
	}
	for _, i := range order {
		g, err := s.creds[i].client(ip)
		if err != nil || g.Connect() != nil {
			continue
		}
		if d, err := system(g); err == nil {
			s.mu.Lock()
			s.works[ip] = i
			s.mu.Unlock()
			return g, d
		}
		g.Conn.Close()
	}
	return nil, nil
}

func system(g *gosnmp.GoSNMP) (*snmpData, error) {
	r, err := g.Get([]string{".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.3.0", ".1.3.6.1.2.1.1.5.0",
		".1.3.6.1.6.3.10.2.1.3.0"})
	if err != nil {
		return nil, err
	}
	if r.Error != gosnmp.NoError || len(r.Variables) != 4 {
		return nil, errors.New("unerwartete Antwort")
	}
	if r.Variables[0].Type != gosnmp.OctetString && r.Variables[1].Type != gosnmp.TimeTicks {
		return nil, errors.New("keine Rechte") // SNMPv3 meldet falsche Zugangsdaten in einem Report
	}
	// sysUpTime beginnt nach 497 Tagen wieder bei null, snmpEngineTime zählt weiter, fehlt aber auf manchen Geräten.
	uptime := max(number(r.Variables[1])/100, number(r.Variables[3]))
	return &snmpData{Descr: text(r.Variables[0]), Uptime: uptime, Name: text(r.Variables[2]),
		Interfaces: []iface{}}, nil
}

func text(v gosnmp.SnmpPDU) string {
	if b, ok := v.Value.([]byte); ok {
		return clean(string(b))
	}
	return ""
}

func number(v gosnmp.SnmpPDU) uint64 {
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(v.Value).Uint64()
	}
	return 0
}

func (s *snmpPoller) identify(ip string) *snmpData {
	g, d := s.connect(ip)
	if g != nil {
		g.Conn.Close()
	}
	return d
}

const (
	ifDescr   = ".1.3.6.1.2.1.2.2.1.2"
	ifType    = ".1.3.6.1.2.1.2.2.1.3"
	ifSpeed   = ".1.3.6.1.2.1.2.2.1.5"
	ifAdmin   = ".1.3.6.1.2.1.2.2.1.7"
	ifOper    = ".1.3.6.1.2.1.2.2.1.8"
	ifInOct   = ".1.3.6.1.2.1.2.2.1.10"
	ifInErr   = ".1.3.6.1.2.1.2.2.1.14"
	ifOutOct  = ".1.3.6.1.2.1.2.2.1.16"
	ifOutErr  = ".1.3.6.1.2.1.2.2.1.20"
	ifName    = ".1.3.6.1.2.1.31.1.1.1.1"
	ifHCIn    = ".1.3.6.1.2.1.31.1.1.1.6"
	ifHCOut   = ".1.3.6.1.2.1.31.1.1.1.10"
	ifHiSpeed = ".1.3.6.1.2.1.31.1.1.1.15"
	ifAlias   = ".1.3.6.1.2.1.31.1.1.1.18"
)

func (s *snmpPoller) poll(ip string) *snmpData {
	g, d := s.connect(ip)
	if g == nil {
		return nil
	}
	defer g.Conn.Close()
	columns := map[string]map[int]gosnmp.SnmpPDU{}
	for _, oid := range []string{ifDescr, ifType, ifAdmin, ifOper, ifSpeed, ifInErr, ifOutErr, ifName, ifAlias, ifHiSpeed, ifHCIn,
		ifHCOut, ifInOct, ifOutOct} {
		rows, err := g.BulkWalkAll(oid)
		if err != nil {
			return d // Das Gerät antwortet, liefert aber keine vollständige Tabelle
		}
		columns[oid] = map[int]gosnmp.SnmpPDU{}
		for _, r := range rows {
			var index int
			if _, err := fmt.Sscanf(strings.TrimPrefix(r.Name, oid+"."), "%d", &index); err == nil {
				columns[oid][index] = r
			}
		}
	}
	now, next := time.Now(), map[int]counters{}
	s.mu.Lock()
	before := s.last[ip]
	s.mu.Unlock()
	for index, name := range columns[ifDescr] {
		if t := number(columns[ifType][index]); t == 24 || len(d.Interfaces) >= 1000 {
			continue // Loopback
		}
		get := func(oid string) gosnmp.SnmpPDU { return columns[oid][index] }
		f := iface{Index: index, Name: text(get(ifName)), Alias: text(get(ifAlias)), Admin: number(get(ifAdmin)) == 1,
			Up: number(get(ifOper)) == 1, Speed: number(get(ifHiSpeed)), In: -1, Out: -1}
		if f.Name == "" {
			f.Name = text(name)
		}
		if f.Speed == 0 {
			f.Speed = number(get(ifSpeed)) / 1e6
		}
		c := counters{now, number(get(ifHCIn)), number(get(ifHCOut)), number(get(ifInErr)) + number(get(ifOutErr))}
		if _, ok := columns[ifHCIn][index]; !ok {
			c.in, c.out = number(get(ifInOct)), number(get(ifOutOct))
		}
		// Kleinere Werte als zuvor: Zähler übergelaufen oder Gerät neu gestartet, dann diese Runde auslassen.
		if b, ok := before[index]; ok && c.in >= b.in && c.out >= b.out && c.errors >= b.errors {
			sec := now.Sub(b.at).Seconds()
			f.In, f.Out = math.Round(float64(c.in-b.in)*8/sec), math.Round(float64(c.out-b.out)*8/sec)
			f.Errors = math.Round(float64(c.errors-b.errors)/sec*100) / 100
		}
		next[index] = c
		d.Interfaces = append(d.Interfaces, f)
	}
	s.mu.Lock()
	s.last[ip] = next
	s.mu.Unlock()
	return d
}
