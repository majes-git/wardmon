package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WardmonAgent"

func stateDir() string { return filepath.Join(os.Getenv("ProgramData"), "WardmonAgent") }

func binaryPath() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "WardmonAgent", "wardmon-agent.exe")
}

func defaultRole() string {
	if h, err := host.Info(); err == nil && h.PlatformFamily == "Standalone Workstation" {
		return "client"
	}
	return "server"
}

// makeStateDir sperrt das Verzeichnis für normale Benutzer, ProgramData ist sonst für alle lesbar.
func makeStateDir() error {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(stateDir(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func registryDomains() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	var out []string
	for _, name := range []string{"Domain", "DhcpDomain", "SearchList"} {
		v, _, err := k.GetStringValue(name)
		if err != nil {
			continue
		}
		for _, d := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
			out = append(out, strings.ToLower(d))
		}
	}
	return out
}

func searchDomains() []string { return registryDomains() }

func fullHostname() string {
	h, _ := os.Hostname()
	h = strings.ToLower(h)
	if d := registryDomains(); len(d) > 0 && !strings.Contains(h, ".") {
		return h + "." + d[0]
	}
	return h
}

func ignoredMount(path string) bool {
	p, err := windows.UTF16PtrFromString(path + `\`)
	return err != nil || windows.GetDriveType(p) != windows.DRIVE_FIXED
}

func dockerDialer() func(context.Context) (net.Conn, error) { return nil }

// failedServices nennt automatisch startende Dienste, die mit einem Fehler beendet sind.
func failedServices(ctx context.Context) ([]string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		s, err := openReadOnly(m, n)
		if err != nil {
			continue
		}
		c, e1 := s.Config()
		st, e2 := s.Query()
		s.Close()
		if e1 != nil || e2 != nil || c.StartType != mgr.StartAutomatic || st.State != svc.Stopped {
			continue
		}
		// 1077: seit dem Systemstart nicht gestartet, bei Diensten mit Auslöser normal
		if st.Win32ExitCode != 0 && st.Win32ExitCode != uint32(windows.ERROR_SERVICE_NEVER_STARTED) {
			out = append(out, n)
		}
	}
	return out, nil
}

func openReadOnly(m *mgr.Mgr, name string) (*mgr.Service, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, p, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

func rebootPending(ctx context.Context) bool {
	for _, path := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			k.Close()
			return true
		}
	}
	return false
}

const updateScript = `$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r=$s.Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
$l=@($r.Updates|ForEach-Object{@{t=$_.Title;s=[bool]($_.MsrcSeverity -or ($_.Categories|Where-Object{$_.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441'}))}})
ConvertTo-Json -Compress -InputObject $l`

func findUpdates(ctx context.Context) (*updates, error) {
	out, _, err := command(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", updateScript)
	if err != nil {
		return &updates{Names: []string{}}, err
	}
	var list []struct {
		T string
		S bool
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &list); err != nil {
		return &updates{Names: []string{}}, err
	}
	var security, other []string
	for _, u := range list {
		if u.S {
			security = append(security, u.T)
		} else {
			other = append(other, u.T)
		}
	}
	return summary(security, other), nil
}

type service struct{}

func (service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- loop(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				log.Print(err)
				return false, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}

func runService() error {
	if is, err := svc.IsWindowsService(); err != nil || !is {
		return runForeground()
	}
	// Ein Dienst hat keine Konsole. Das Log beginnt bei jedem Start neu, damit es nicht wächst.
	f, err := os.Create(statePath("agent.log"))
	if err != nil {
		return err
	}
	defer f.Close()
	log.SetFlags(log.LstdFlags)
	log.SetOutput(f)
	return svc.Run(serviceName, service{})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// stopService hält einen vorhandenen Dienst an und wartet, bis er beendet ist.
func stopService(s *mgr.Service) {
	s.Control(svc.Stop)
	for range 40 {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func installService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	target := binaryPath()
	s, err := m.OpenService(serviceName)
	if err == nil {
		stopService(s)
	}
	if e := os.MkdirAll(filepath.Dir(target), 0o755); e != nil {
		return e
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	if !strings.EqualFold(self, target) {
		if e := copyFile(self, target); e != nil {
			return e
		}
	}
	if err != nil {
		s, err = m.CreateService(serviceName, target, mgr.Config{DisplayName: "Wardmon-Agent", StartType: mgr.StartAutomatic,
			Description: "Meldet den Zustand dieses Rechners an das Monitoring"}, "run")
		if err != nil {
			return err
		}
		restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 10 * time.Second}
		if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 86400); err != nil {
			return err
		}
	}
	defer s.Close()
	return s.Start()
}

func removeService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	} else if err != nil {
		return err
	}
	defer s.Close()
	stopService(s)
	return s.Delete() // Das Programm selbst läuft gerade und bleibt liegen
}

func isRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
