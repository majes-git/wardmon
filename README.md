# Wardmon (Prototyp 0.7)

Wardmon ist ein verteiltes Monitoring auf Basis von Icinga 2: eine responsive Web-UI in Python (FastAPI, Bootstrap 5), ein
Docker-Setup für zwei hochverfügbare Knoten, ein Wächter an einem anderen Standort, ein Abgleich mit Proxmox, ein eigener
Agent für Linux, Windows und macOS sowie Netzwerkscan und SNMP für Geräte ohne Agent.

## Einrichten auf zwei VMs

Jede Instanz (zum Beispiel monitoring.example.com und monitoring.example.org) ist eine eigene Installation mit
eigenem VM-Paar, eigenen Hosts, Benutzern und Alarmen. Die Schritte unten also je Instanz einmal mit der passenden Domain.

Voraussetzungen: Docker mit Compose und diese Freigaben in der Firewall:

| Port | Von | Wofür |
| --- | --- | --- |
| 443, 80 | Benutzer, Wächter, Let's Encrypt | Web-UI, Zertifikat |
| 8444 | alle Rechner mit Agent | Berichte der Agenten |
| 5665, 8443 | nur die jeweils andere VM (5665 auch Satelliten) | Icinga, Vertretung der Web-UI |

```sh
docker build -t wardmon:0.7 .                        # auf beiden VMs
# VM 1
sudo deploy/setup.sh first mon1 mon2 <IP VM2> monitoring.example.com
sudo deploy/add-user.sh max operator --token          # Token nur nötig für die REST-API
# deploy/secrets/join.tar sicher auf VM 2 kopieren, dann dort:
sudo deploy/setup.sh join mon2 mon1 <IP VM1> monitoring.example.com join.tar
```

`join.tar` enthält Geheimnisse und muss danach auf beiden VMs gelöscht werden. Wer nach dem Erstellen von `join.tar`
Benutzer anlegt, kopiert `deploy/secrets/users.json` auf VM 2. Hosts und Services stehen auf VM 1 in
`/data/etc/icinga2/zones.d/master/` des Icinga-Containers, VM 2 bekommt sie automatisch.

## Eine Adresse für beide Knoten

Im DNS bekommt die Domain zwei A-Records, einen je VM (öffentliche IPs, TTL 300). Ist eine VM weg, nimmt der Browser die
andere Adresse, das kann beim ersten Aufruf einige Sekunden dauern. Läuft auf einer VM nur die Web-UI nicht, holt Caddy
die Seite vom anderen Knoten. Anmeldungen gelten auf beiden.

Das Zertifikat holt und erneuert Caddy bei Let's Encrypt. Dafür müssen beide VMs über Port 80 aus dem Internet erreichbar
sein. Ohne das ein vorhandenes Zertifikat nach `deploy/certs/` legen und `deploy/tls.conf` anpassen.

## Wächter im HQ

Ein kleiner Rechner im HQ (am besten an einer USV) mit Docker prüft beide Knoten alle 30 Sekunden und alarmiert nach drei
Fehlversuchen selbst per E-Mail und Push. Ein Wächter kann beide Instanzen bewachen.

```sh
# Auf VM 1 jeder Instanz, erzeugt secrets/waechter-<domain>.tar:
sudo deploy/waechter-paket.sh <öffentliche IP VM1> <öffentliche IP VM2>
# Im HQ, für jede Instanz einmal:
docker build -t wardmon:0.7 .
sudo deploy/waechter/hinzufuegen.sh waechter-<domain>.tar
```

Danach `deploy/waechter/mail.env` ausfüllen und dort `docker compose up -d`. Der Mailserver darf nicht im selben RZ stehen,
sonst fällt er mit aus. Die Pakete enthalten Geheimnisse und müssen nach dem Einspielen gelöscht werden. Zuletzt auf VM 1
in `alarme.conf` `WaechterAktiv = true` setzen und `./uebernehmen.sh` aufrufen. Dann meldet die Zentrale, wenn der Wächter
länger als `WaechterFrist` schweigt.

- Kontakte, Geräte und Stufenzeiten holt der Wächter laufend von der Zentrale und merkt sie sich.
- Bei einem Gesamtausfall eskaliert er wie die Alarmkette. Bestätigen lässt sich dieser Alarm nicht, er endet mit der
  Entwarnung. Einzelstörungen gehen nur an die erste Stufe.
- Sind auch die Vergleichsziele (`REFERENCES`, Standard 1.1.1.1, 8.8.8.8 und 9.9.9.9 auf Port 443) nicht erreichbar, ist das HQ
  selbst offline und der Wächter meldet nichts.
- Ab 14 Tagen Restlaufzeit warnt er vor einem ablaufenden Zertifikat.

## Alarme einrichten

1. **E-Mail:** `deploy/mail.env` auf beiden VMs ausfüllen, dann dort in `deploy/` `docker compose up -d`.
2. **Kette:** `deploy/alarme.conf` auf VM 1 anpassen (Kontakte, Zeiten, Wiederholung), dann `sudo ./uebernehmen.sh`. Kontakte
   müssen so heißen wie das Login in der Web-UI.
3. **Push:** Unter „Alarme“ auf jedem Gerät einschalten. Auf dem iPhone die Seite zuerst über „Teilen“ und „Zum
   Home-Bildschirm“ hinzufügen (ab iOS 16.4) und dort öffnen.

Push braucht ein Zertifikat, dem das Gerät vertraut, das von Let's Encrypt genügt.
Die Master müssen ausgehend `*.push.apple.com`, `fcm.googleapis.com`, `updates.push.services.mozilla.com` und
`*.notify.windows.com` über HTTPS erreichen.

Einzelne Systeme ausnehmen: `vars.alarme = false` am Host oder Service. Mehr als 5 Alarme pro Minute und Empfänger kommen
je Knoten gesammelt nach einer Minute. Fällt ein Knoten genau in dieser Minute hart aus, geht die Sammelmeldung verloren,
die Wiederholung aus `alarme.conf` holt sie nach.

Den Port 8443 sichert das Icinga-Zertifikat des Knotens. Icinga erneuert es von selbst, Caddy liest es erst nach
`docker compose restart caddy` neu, also mindestens einmal im Jahr neu starten.

## Proxmox-Abgleich

Einmal pro Minute liest das Monitoring Server, VMs und Container aus Proxmox und legt sie als Hosts an. Eine VM hängt immer
an dem Server, auf dem sie gerade läuft, auch nach einer Live-Migration. Fällt der Server aus, kommt ein Alarm für ihn und
keiner für seine VMs.

1. In Proxmox je Cluster und je einzelnem Server einen nur lesenden Zugang anlegen:

   ```sh
   pveum user add monitoring@pve
   pveum user token add monitoring@pve icinga --privsep 0   # zeigt das Geheimnis einmal an
   pveum acl modify / --users monitoring@pve --roles PVEAuditor
   openssl x509 -noout -fingerprint -sha256 -in /etc/pve/local/pve-ssl.pem   # bei eigenem Zertifikat pveproxy-ssl.pem
   ```
2. Port 8006 der Proxmox-Server für beide Master-VMs freigeben. Für Server im HQ braucht es dafür die
   Standortverbindung.
3. Auf VM 1 `deploy/proxmox.conf` ausfüllen und `sudo ./uebernehmen.sh` aufrufen. Der zweite Knoten bekommt die Datei
   automatisch. Die Datei enthält Geheimnisse.

| Was | Verhalten |
| --- | --- |
| Neue VM | wird überwacht, sobald sie läuft oder „Start beim Booten“ gesetzt ist |
| VM gestoppt | Alarm nach drei Abfragen, auch wenn sie absichtlich gestoppt wurde. Vorher Wartung setzen oder bestätigen |
| VM in Sicherung oder Migration | kein Alarm |
| VM in Proxmox gelöscht | kein Alarm, der Host verschwindet nach 24 Stunden |
| Vorlagen, Tag `monitoring-aus` | werden nicht überwacht |
| Name schon vergeben | der Host heißt `<name>-<quelle>` |
| Quelle aus `proxmox.conf` entfernt | `uebernehmen.sh` löscht ihre Hosts |
| Über die Hälfte der VMs fehlt plötzlich (ab 3) | Alarm am Abgleich, es wird nichts geändert |

Dazu kommen je Server Arbeitsspeicher (Warnung ab 90 %, kritisch ab 97 %), Systemplatte und Speicher (85 % und 95 %).
Das prüft nur, ob eine VM läuft, nicht was in ihr passiert. Die IP-Adresse einer VM kennt Proxmox nur mit Guest-Agent, bei
Proxmox VE 8 fehlt PVEAuditor dafür das Recht `VM.Monitor`. Die Überwachung funktioniert auch ohne Adresse.

Eigene Regeln können an `host.vars.pve_quelle`, `pve_typ` (`server` oder `vm`), `pve_art` (`qemu` oder `lxc`), `pve_server`
und `pve_tags` anknüpfen. Icinga wertet solche Regeln beim Anlegen des Hosts und beim Neuladen aus.

## Agent

Der Agent schickt jede Minute einen Bericht per HTTPS. Er öffnet keinen Port und führt nichts aus, was die Zentrale schickt.
Jeder Agent bekommt bei der Registrierung ein eigenes Zertifikat, das er selbst erneuert. Damit kann er nur für seinen
eigenen Host melden.

1. Die Programme mit `agent/build.sh` nach `deploy/agent-dist/` übersetzen (braucht Go). Im Zip liegen sie schon übersetzt.
2. SRV-Record in jeder Domain mit Agenten anlegen, dann finden sie die Zentrale von allein:

   ```
   _wardmon-agent._tcp.example.com. 300 IN SRV 10 10 8444 mon1.example.com.
   _wardmon-agent._tcp.example.com. 300 IN SRV 10 10 8444 mon2.example.com.
   ```

   Ohne SRV-Record `-server monitoring.example.com` angeben. Der Agent sucht in der Domain des Rechners und in den
   Suchdomains, die er zum Beispiel per DHCP bekommen hat.
3. Auf einer Master-VM ein Token erzeugen: `sudo ./agent-token.sh` (gilt 24 Stunden für beliebig viele Rechner).
4. Auf den Rechnern installieren:

   ```sh
   # Linux und macOS
   curl -fsS https://monitoring.example.com/agent/install.sh | sudo sh -s -- <Token>
   ```
   ```powershell
   # Windows, PowerShell als Administrator
   Invoke-WebRequest https://monitoring.example.com/agent/wardmon-agent-windows-amd64.exe -OutFile $env:TEMP\agent.exe
   & $env:TEMP\agent.exe install -token <Token>
   ```

| Was | Verhalten |
| --- | --- |
| Geprüft werden | CPU, Arbeitsspeicher, Platten, fehlgeschlagene Dienste, Docker-Container, Updates, ausstehender Neustart, Uhrzeit |
| Läuft in einer Proxmox-VM | gehört zum selben Host, erkannt an der MAC-Adresse |
| Server (Vorgabe außer Windows-Arbeitsplatz und Mac) | Alarm, wenn der Agent länger als `AgentFrist` schweigt |
| Client (`-rolle client`) | darf jederzeit aus sein |
| Rechner neu installiert | Token mit `./agent-token.sh --ersetzen <Host>` erzeugen, der alte Agent ist dann gesperrt |
| Agent sperren | Host in Icinga löschen |

Grenzwerte und Frist stehen in `deploy/agenten.conf`, übernehmen mit `sudo ./uebernehmen.sh`. Was der Agent sendet, zeigt
`wardmon-agent show`. Grenzen: Docker nur unter Linux, fehlgeschlagene Dienste nicht auf dem Mac, dort auch keine
Unterscheidung nach Sicherheitsupdates. Programme für Windows und macOS sind nicht signiert, beide Systeme können deshalb
warnen.

## Geräte ohne Agent: Netzwerkscan und SNMP

Ein Rechner mit Agent wird je Standort zum Hilfsrechner. Er sucht Geräte in den Netzen, die Sie ihm erlauben, und prüft die
freigegebenen jede Minute. Ins Monitoring kommt ein gefundenes Gerät erst nach Freigabe in der Web-UI unter „Netzwerk“.

1. Den Agenten auf dem Rechner installieren (siehe oben).
2. Auf dem Rechner `/etc/wardmon-agent/netz.json` anlegen, nur für root lesbar (`chmod 600`), und den Dienst neu starten:

   ```json
   {
     "netze": ["192.168.10.0/24"],
     "ausschluss": ["192.168.10.200/29"],
     "suche_minuten": 60,
     "snmp": [
       {"benutzer": "monitor", "auth": "SHA256", "auth_passwort": "...", "priv": "AES", "priv_passwort": "..."}
     ]
   }
   ```

   `wardmon-agent netz` sucht einmal und zeigt das Ergebnis, ohne etwas zu senden. Für Geräte ohne SNMPv3 geht
   `{"community": "..."}` (SNMPv2c, unverschlüsselt).
3. In `deploy/agenten.conf` den Hostnamen bei `NetzHilfsrechner` unter seinem Standort eintragen und `sudo ./uebernehmen.sh`
   ausführen. Zwei Hilfsrechner an einem Standort vertreten sich gegenseitig.
4. In der Web-UI unter „Netzwerk“ freigeben. „Hängt an“ nennt den Switch oder Router davor. Fällt der aus, unterdrückt Icinga
   die Alarme der Geräte dahinter.

| Was | Verhalten |
| --- | --- |
| Suche | Ping und rund 30 bekannte Ports. Ausgeschlossene Adressen spricht der Hilfsrechner nie an, auch nicht auf Anweisung der Zentrale |
| Zugangsdaten für SNMP | bleiben auf dem Hilfsrechner, die Zentrale kennt sie nicht |
| Schon bekannte Rechner (Agent, Proxmox) | erscheinen nicht unter den Funden |
| Neue IP-Adresse per DHCP | wird übernommen, erkannt an der MAC-Adresse. Hinter einem Router ist keine MAC sichtbar, dort zählt die IP-Adresse |
| Ports von Switches | eigener Service für jeden Port mit Beschreibung am Gerät (`description`), die übrigen nur als Summe |
| Alarm | keine Verbindung an einem beschriebenen Port, hohe Auslastung, Übertragungsfehler, Neustart, Ablauf eines Zertifikats |
| Hilfsrechner fällt aus | Alarm für ihn, die Geräte behalten ihren letzten Stand |

## REST-API

Mit `Authorization: Bearer <Token>`, nur lesend: `/api/v1/status`, `/api/v1/problems?view=open|handled|suppressed|soft`,
`/api/v1/hosts` und `/api/v1/services` (Filter `q`, `state`, `group`, `limit`, `offset`).

## Testumgebung

`testenv/run.sh` startet beide Knoten auf einem Rechner mit 1000 Hosts und 10000 Services (Dummy-Checks),
`testenv/run.sh down` räumt auf. Die UI liegt dann unter https://localhost:8441 und :8442, Benutzer legt
`/tmp/wardmon-test/mon1/deploy/add-user.sh` an. Tests: siehe Kopf von `tests/test_e2e.py` und
`tests/test_alerts.py`, für den Wächter `tests/test_watcher.py`, für Proxmox `tests/test_proxmox.py`, für den Agenten
`tests/test_agent.py`, für den Netzwerkscan `tests/test_network.py` und unter Last `testenv/last_agenten.py`. Mails und Push landen in einem Test-Empfänger (http://localhost:9000/log).

## Noch nicht enthalten

Bereitschaftspläne, WhatsApp, Verlauf und Messwertgrafiken, Schwachstellenabgleich, SSO/2FA. SNMPv1 und SNMP-Traps
versteht der Hilfsrechner nicht, IPv6-Netze durchsucht er nicht.
