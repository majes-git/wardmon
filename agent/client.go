package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	serverName  = "agent-gateway" // Name im Zertifikat der Zentrale, unabhängig von ihrer Adresse
	defaultPort = "8444"
	srvService  = "wardmon-agent"
	interval    = time.Minute
)

type config struct {
	Server string `json:"server,omitempty"` // leer: per SRV-Record suchen
	Role   string `json:"rolle"`
	Host   string `json:"host"`
}

func statePath(name string) string { return filepath.Join(stateDir(), name) }

func writeState(name string, data []byte) error {
	tmp := statePath(name + ".neu")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(name))
}

// endpoints liefert alle Adressen der Zentrale. Gefälschte DNS-Antworten schaden nicht:
// Der Agent spricht nur mit einer Gegenstelle, deren Zertifikat von der CA aus dem Token stammt.
func endpoints(ctx context.Context, server string) ([]string, error) {
	if server != "" {
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			host, port = strings.Trim(server, "[]"), defaultPort
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		mrand.Shuffle(len(ips), func(i, j int) { ips[i], ips[j] = ips[j], ips[i] })
		for i := range ips {
			ips[i] = net.JoinHostPort(ips[i], port)
		}
		return ips, nil
	}
	domains := searchDomains()
	for _, d := range domains {
		_, records, err := net.DefaultResolver.LookupSRV(ctx, srvService, "tcp", d)
		if err != nil || len(records) == 0 {
			continue
		}
		var out []string
		for _, r := range records {
			out = append(out, net.JoinHostPort(strings.TrimSuffix(r.Target, "."), strconv.Itoa(int(r.Port))))
		}
		return out, nil
	}
	return nil, fmt.Errorf("kein SRV-Record _%s._tcp in %s gefunden, bitte -server angeben", srvService,
		strings.Join(domains, ", "))
}

func tlsConfig(ca *x509.Certificate, cert *tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	c := &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}

type statusError struct {
	code int
	text string
}

func (e statusError) Error() string { return e.text }

// post schickt body an die erste Adresse, die antwortet,.
func post(ctx context.Context, conf *tls.Config, addrs []string, path string, body, answer any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	err = errors.New("keine Adresse der Zentrale bekannt")
	for _, addr := range addrs {
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		}
		tr := &http.Transport{TLSClientConfig: conf, DialContext: dial, DisableKeepAlives: true}
		client := &http.Client{Transport: tr, Timeout: 25 * time.Second}
		req, e := http.NewRequestWithContext(ctx, "POST", "https://"+serverName+":"+defaultPort+path, bytes.NewReader(data))
		if e != nil {
			return e
		}
		req.Header.Set("Content-Type", "application/json")
		resp, e := client.Do(req)
		if e != nil {
			err = fmt.Errorf("%s: %w", addr, e)
			continue
		}
		reply, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return json.Unmarshal(reply, answer)
		}
		var d struct{ Detail any }
		json.Unmarshal(reply, &d)
		err = statusError{resp.StatusCode, fmt.Sprintf("%s antwortet mit HTTP %d: %v", addr, resp.StatusCode, d.Detail)}
		if resp.StatusCode < 500 {
			return err // Der andere Knoten würde dasselbe sagen
		}
	}
	return err
}

func newRequest() (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

// enroll registriert den Rechner. Das Token endet mit dem SHA-256-Wert der CA, daran erkennt der Agent die Zentrale.
func enroll(token, server, role string) error {
	if _, err := os.Stat(statePath("agent.pem")); err == nil {
		log.Print("Dieser Rechner ist schon registriert, die Registrierung bleibt bestehen.")
		return nil
	}
	want, err := hex.DecodeString(token[strings.LastIndex(token, ".")+1:])
	if err != nil || len(want) != sha256.Size {
		return errors.New("das Token ist unvollständig")
	}
	if err := makeStateDir(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	addrs, err := endpoints(ctx, server)
	if err != nil {
		return err
	}
	var ca *x509.Certificate
	conf := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // geprüft wird hier:
		VerifyConnection: func(cs tls.ConnectionState) error {
			for _, c := range cs.PeerCertificates {
				if sum := sha256.Sum256(c.Raw); !bytes.Equal(sum[:], want) {
					continue
				}
				pool := x509.NewCertPool()
				pool.AddCert(c)
				if _, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: serverName}); err != nil {
					return err
				}
				ca = c
				return nil
			}
			return errors.New("die Gegenstelle gehört nicht zu diesem Token")
		}}
	key, csr, err := newRequest()
	if err != nil {
		return err
	}
	info := identity(addrs[0])
	req := map[string]any{"token": token, "csr": string(csr), "rolle": role, "info": info}
	var answer struct{ Host, Certificate string }
	if err := post(ctx, conf, addrs, "/agent/v1/enroll", req, &answer); err != nil {
		return err
	}
	if _, err := tls.X509KeyPair([]byte(answer.Certificate), key); err != nil {
		return fmt.Errorf("die Zentrale hat ein unpassendes Zertifikat geschickt: %w", err)
	}
	c, _ := json.MarshalIndent(config{server, role, answer.Host}, "", "  ")
	if err := writeState("config.json", c); err != nil {
		return err
	}
	if err := writeState("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})); err != nil {
		return err
	}
	// Schlüssel und Zertifikat in einer Datei, damit sie beim Erneuern immer zusammenpassen
	if err := writeState("agent.pem", append(key, answer.Certificate...)); err != nil {
		return err
	}
	log.Printf("Registriert als %q.", answer.Host)
	return nil
}

func loop(ctx context.Context) error {
	var conf config
	raw, err := os.ReadFile(statePath("config.json"))
	if err == nil {
		err = json.Unmarshal(raw, &conf)
	}
	if err != nil {
		return fmt.Errorf("noch nicht registriert, zuerst install aufrufen: %w", err)
	}
	caPEM, err := os.ReadFile(statePath("ca.pem"))
	if err != nil {
		return err
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return errors.New("ca.pem ist beschädigt")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	collector := newCollector()
	log.Printf("Agent %s läuft als %q", version, conf.Host)
	go watchNetwork(ctx, func(r netReport) ([]watched, error) {
		tc, _, addrs, err := connection(ctx, conf, ca)
		if err != nil {
			return nil, err
		}
		var answer struct{ Watch []watched }
		err = post(ctx, tc, addrs, "/agent/v1/network", r, &answer)
		return answer.Watch, err
	})
	time.Sleep(5 * time.Second) // sonst misst der erste Bericht die CPU nur über Millisekunden
	var last string
	for {
		start := time.Now()
		err := cycle(ctx, conf, ca, collector)
		if ctx.Err() != nil {
			return nil
		}
		// Nur Änderungen melden, sonst füllt eine lange Störung das Log.
		text := ""
		if err != nil {
			text = err.Error()
		}
		if text != last {
			if text == "" {
				text = "Verbindung zur Zentrale steht wieder"
				last = ""
			} else {
				last = text
			}
			log.Print(text)
		}
		wait := interval - time.Since(start)
		// Etwas Streuung, damit nach einem Neustart der Zentrale nicht alle zugleich kommen
		wait = max(wait, 5*time.Second) + time.Duration(mrand.IntN(4000)-2000)*time.Millisecond
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// connection liest den aktuellen Schlüssel und sucht die Zentrale.
func connection(ctx context.Context, conf config, ca *x509.Certificate) (*tls.Config, *tls.Certificate, []string, error) {
	pemData, err := os.ReadFile(statePath("agent.pem"))
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := tls.X509KeyPair(pemData, pemData)
	if err != nil {
		return nil, nil, nil, err
	}
	addrs, err := endpoints(ctx, conf.Server)
	return tlsConfig(ca, &cert), &cert, addrs, err
}

func cycle(ctx context.Context, conf config, ca *x509.Certificate, c *collector) error {
	tc, cert, addrs, err := connection(ctx, conf, ca)
	if err != nil {
		return err
	}
	report := c.collect(ctx, false)
	report.Info = identity(addrs[0])
	if err := post(ctx, tc, addrs, "/agent/v1/report", report, &struct{}{}); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	if time.Until(leaf.NotAfter) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
		return nil
	}
	key, csr, err := newRequest()
	if err != nil {
		return err
	}
	var answer struct{ Certificate string }
	if err := post(ctx, tc, addrs, "/agent/v1/renew", map[string]string{"csr": string(csr)}, &answer); err != nil {
		return fmt.Errorf("Zertifikat ließ sich nicht erneuern: %w", err)
	}
	if _, err := tls.X509KeyPair([]byte(answer.Certificate), key); err != nil {
		return err
	}
	log.Print("Zertifikat erneuert")
	return writeState("agent.pem", append(key, answer.Certificate...))
}
