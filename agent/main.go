// Der Wardmon-Agent sammelt Messwerte und schickt sie jede Minute per HTTPS an die Zentrale.
// Er öffnet keinen Port und führt nichts aus, was ihm die Zentrale schickt.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"context"
)

var version = "dev"

const usage = `Aufruf:
  wardmon-agent install -token <Token> [-server host[:port]] [-rolle server|client]
      registriert diesen Rechner und richtet den Dienst ein
  wardmon-agent uninstall   entfernt Dienst, Schlüssel und Programm
  wardmon-agent run         läuft im Vordergrund (so startet ihn der Dienst)
  wardmon-agent show        zeigt, was an die Zentrale geht, ohne etwas zu senden
  wardmon-agent netz        sucht einmal in den Netzen aus netz.json und zeigt die Funde
  wardmon-agent version
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		token := fs.String("token", "", "Registrierungs-Token")
		server := fs.String("server", "", "Adresse der Zentrale, sonst per SRV-Record")
		role := fs.String("rolle", defaultRole(), "server: Schweigen löst Alarm aus, client: darf aus sein")
		noService := fs.Bool("ohne-dienst", false, "nur registrieren")
		fs.Parse(os.Args[2:])
		if *token == "" || (*role != "server" && *role != "client") {
			fs.Usage()
			os.Exit(2)
		}
		if err = enroll(*token, *server, *role); err == nil && !*noService {
			err = installService()
		}
	case "uninstall":
		if err = removeService(); err == nil {
			err = os.RemoveAll(stateDir())
		}
	case "run":
		err = runService()
	case "show":
		c := newCollector()
		out, _ := json.MarshalIndent(c.collect(context.Background(), true), "", "  ")
		fmt.Println(string(out))
	case "netz":
		var c *netConfig
		if c, err = readNetConfig(); err == nil && c == nil {
			err = fmt.Errorf("%s fehlt", netConfigPath())
		} else if err == nil {
			found, _ := newScanner(c).discover(context.Background())
			out, _ := json.MarshalIndent(found, "", "  ")
			fmt.Println(string(out))
		}
	case "version":
		fmt.Println(version, runtime.GOOS, runtime.GOARCH)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal("Fehler: ", err)
	}
}

// runForeground läuft, bis das System den Prozess beendet.
func runForeground() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return loop(ctx)
}
