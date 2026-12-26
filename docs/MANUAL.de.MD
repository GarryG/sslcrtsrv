
# SSLCrtSrv Handbuch

*Version: 1.0.3 / Letzte Aktualisierung: 2026-12-26* 

SSLCrtSrv ist ein selbst gehostetes Client/Server-System zum zentralen Anfordern, Ausstellen und sicheren Verteilen von TLS-Zertifikaten - per ACME-DNS-01-Automatisierung oder manuellem Upload - an beliebig viele registrierte Client-Hosts. Ein Administrator und ein Server ersetzen die manuelle Zertifikatsverwaltung pro Host über eine gesamte Host-Landschaft hinweg.

## Inhaltsverzeichnis

- [1. Einführung](#1-einführung)
  - [1.1. Überblick und Ziele](#11-überblick-und-ziele)
  - [1.2. Hauptfunktionen](#12-hauptfunktionen)
  - [1.3. Systemkomponenten im Überblick](#13-systemkomponenten-im-überblick)
  - [1.4. Terminologie und Glossar](#14-terminologie-und-glossar)
  - (1.5. Vergleich mit alternativen Ansätzen - verschoben nach `TECHNICAL_REFERENCE.de.md` Abschnitt 1)

- [2. Voraussetzungen](#2-voraussetzungen)
  - [2.1. Unterstützte Betriebssysteme](#21-unterstützte-betriebssysteme)
  - [2.2. Python-Version und Laufzeitabhängigkeiten](#22-python-version-und-laufzeitabhängigkeiten)
  - [2.3. Externe Tools](#23-externe-tools)
    - [2.3.1. acme.sh](#231-acmesh)
    - [2.3.2. dig / dnsutils](#232-dig--dnsutils)
    - [2.3.3. DNS-Backend (z. B. PowerDNS)](#233-dns-backend-z-b-powerdns)
  - [2.4. Anforderungen an den Server-Host](#24-anforderungen-an-den-server-host)
  - [2.5. Anforderungen an den Client-Host](#25-anforderungen-an-den-client-host)
  - [2.6. Optionale Komponenten](#26-optionale-komponenten)
    - [2.6.1. systemd](#261-systemd)

- [3. Architektur und technisches Design](#3-architektur-und-technisches-design) (verschoben nach `TECHNICAL_REFERENCE.de.md` Abschnitt 2)

- [4. Installation und Deployment](#4-installation-und-deployment)
  - [4.1. Debian-Pakete](#41-debian-pakete)
    - [4.1.1. sslcrtsrv-server](#411-sslcrtsrv-server)
    - [4.1.2. sslcrtsrv-client](#412-sslcrtsrv-client)
  - [4.2. Generische (distributionsunabhängige) Tarballs](#42-generische-distributionsunabhängige-tarballs)
  - [4.3. Schritt-für-Schritt-Ersteinrichtung](#43-schritt-für-schritt-ersteinrichtung)
    - [4.3.1. Server-Initialisierung](#431-server-initialisierung)
    - [4.3.2. Client-Initialisierung und Registrierung](#432-client-initialisierung-und-registrierung)
  - [4.4. Verwaltung des systemd-Dienstes](#44-verwaltung-des-systemd-dienstes)
  - [4.5. Upgrade](#45-upgrade)
  - [4.6. ACME-Server-Einrichtung und Reverse Proxy](#46-acme-server-einrichtung-und-reverse-proxy)
  - [4.7. RPM-Pakete](#47-rpm-pakete)
  - [4.8. Windows-Client](#48-windows-client)

- [5. Konfigurationsreferenz](#5-konfigurationsreferenz)
  - [5.1. Server-Konfiguration (server_config.json)](#51-server-konfiguration-server_configjson)
  - [5.2. Client-Konfiguration (client_config.json)](#52-client-konfiguration-client_configjson)
  - [5.3. Konfiguration für Zertifikats-Requests (crtrequest_config.json)](#53-konfiguration-für-zertifikats-requests-crtrequest_configjson)
  - [5.4. Übersicht der Speicherorte der Konfigurationsdateien](#54-übersicht-der-speicherorte-der-konfigurationsdateien)

- [6. Tool- und Skript-Referenz](#6-tool--und-skript-referenz)
  - [6.1. server.py (scs-server)](#61-serverpy-scs-server)
  - [6.2. client.py (scs-client)](#62-clientpy-scs-client)
  - [6.3. crtmanager.py (scs-crtmanager)](#63-crtmanagerpy-scs-crtmanager)
  - [6.4. cltmanager.py (scs-cltmanager)](#64-cltmanagerpy-scs-cltmanager)
  - [6.5. crtrequest.py (scs-crtrequest)](#65-crtrequestpy-scs-crtrequest)
  - [6.6. admintui (scs-admintui)](#66-admintui-scs-admintui)
  - [6.7. build-tarballs.py](#67-build-tarballspy)
  - [6.8. dbmigrate.py (scs-dbmigrate)](#68-dbmigratepy-scs-dbmigrate)
  - [6.9. acme_server.py (scs-acme-server)](#69-acme_serverpy-scs-acme-server)

- [7. Leitfaden zum admintui-Dashboard](#7-leitfaden-zum-admintui-dashboard)
  - [7.1. Navigation, Layout und Keybindings](#71-navigation-layout-und-keybindings)
  - [7.2. Tab „Onboarding“](#72-tab-onboarding)
  - [7.3. Tab „Certificates“](#73-tab-certificates)
  - [7.4. Tab „Requests“](#74-tab-requests)
  - [7.5. Tab „Clients“](#75-tab-clients)
  - [7.6. Tab „Config“](#76-tab-config)
  - [7.7. Tab „Maintenance“](#77-tab-maintenance)
  - [7.8. Tab „Notifiers“](#78-tab-notifiers)

- [8. Referenz zur Datenspeicherung](#8-referenz-zur-datenspeicherung)
  - [8.1. Verzeichnisstruktur](#81-verzeichnisstruktur)
    - [8.1.1. /etc/sslcrtsrv](#811-etcsslcrtsrv)
    - [8.1.2. /opt/sslcrtsrv](#812-optsslcrtsrv)
    - [8.1.3. acme.sh-Arbeitsverzeichnisse pro Zertifikat](#813-acmesh-arbeitsverzeichnisse-pro-zertifikat)
  - [8.2. Datenbankschema](#82-datenbankschema) (verschoben nach `TECHNICAL_REFERENCE.de.md` Abschnitt 3)

- [9. Administrations-Workflows](#9-administrations-workflows)
  - [9.1. Onboarding eines neuen Clients](#91-onboarding-eines-neuen-clients)
  - [9.2. Zertifikate anfordern und freigeben](#92-zertifikate-anfordern-und-freigeben)
  - [9.3. Zertifikate erneuern](#93-zertifikate-erneuern)
  - [9.4. DNS- und Ausstellungsfehler diagnostizieren und beheben](#94-dns--und-ausstellungsfehler-diagnostizieren-und-beheben)
  - [9.5. Registration Secret rotieren](#95-registration-secret-rotieren)
  - [9.6. Tokens des DNS-Providers rotieren](#96-tokens-des-dns-providers-rotieren)
  - [9.7. Zertifikate manuell hinzufügen oder aktualisieren](#97-zertifikate-manuell-hinzufügen-oder-aktualisieren)
  - [9.8. Zertifikate und Clients löschen](#98-zertifikate-und-clients-löschen)
  - [9.9. Client-Paket verteilen und aktualisieren](#99-client-paket-verteilen-und-aktualisieren)
  - [9.10. ACME-Accounts und Orders verwalten](#910-acme-accounts-und-orders-verwalten)
  - [9.11. Auto-Approval für Trusted Clients (manuelles Confirm/Assign überspringen)](#911-auto-approval-für-trusted-clients-manuelles-confirmassign-überspringen)
  - [9.12. Konfigurationsbeispiele für gerätespezifische ACME-Clients](#912-konfigurationsbeispiele-für-gerätespezifische-acme-clients)
    - [9.12.1. acme.sh](#9121-acmesh)
    - [9.12.2. FortiGate (FortiOS bis 7.4)](#9122-fortigate-fortios-bis-74)
  - [9.13. Netblock- und GeoIP-Zugriffskontrolle](#913-netblock--und-geoip-zugriffskontrolle)
  - [9.14. systemd-Hardening](#914-systemd-hardening)
  - [9.15. Private Schlüssel beim Client (CSR-Modus)](#915-private-schlüssel-beim-client-csr-modus)
  - [9.16. Geprüfte Installation mit Rücknahme](#916-geprüfte-installation-mit-rücknahme)

- [10. Benachrichtigungen](#10-benachrichtigungen)
  - [10.1. E-Mail-Benachrichtigungen](#101-e-mail-benachrichtigungen)
  - [10.2. Mehrere benannte Notifier](#102-mehrere-benannte-notifier)
    - [10.2.1. Beispiel: Je ein Notifier pro Typ](#1021-beispiel-je-ein-notifier-pro-typ)
    - [10.2.2. Beispiel: Slack, Discord, Telegram und weitere über `webhook`](#1022-beispiel-slack-discord-telegram-und-weitere-über-webhook)
  - [10.3. Event-Routing](#103-event-routing)
    - [10.3.1. `client.py`: Wie Benachrichtigungen erfasst werden](#1031-clientpy-wie-benachrichtigungen-erfasst-werden)
  - [10.4. Einen Notifier testen](#104-einen-notifier-testen)
  - [10.5. Test-Button im Notifiers-Tab von admintui](#105-test-button-im-notifiers-tab-von-admintui)
  - [10.6. Logging](#106-logging)
  - [10.7. Rate Limiting für Benachrichtigungen](#107-rate-limiting-für-benachrichtigungen)
    - [10.7.1. Beispiel](#1071-beispiel)

- [11. Troubleshooting](#11-troubleshooting)
  - [11.1. Häufige Fehlermeldungen](#111-häufige-fehlermeldungen)
  - [11.2. Diagnose von DNS- und ACME-Fehlern](#112-diagnose-von-dns--und-acme-fehlern)
  - [11.3. Diagnose von Verbindungsproblemen](#113-diagnose-von-verbindungsproblemen)
  - [11.4. Logs und Debug-Optionen](#114-logs-und-debug-optionen)
  - [11.5. Troubleshooting speziell für den ACME-Server](#115-troubleshooting-speziell-für-den-acme-server)

- [12. Anhänge](#12-anhänge)
  - [A. Kommandozeilen-Kurzreferenz](#a-kommandozeilen-kurzreferenz)
  - [B. Exit-Codes](#b-exit-codes)
  - [C. Glossar der Statuscodes und Konstanten](#c-glossar-der-statuscodes-und-konstanten) (verschoben nach `TECHNICAL_REFERENCE.de.md` Abschnitt 4)
  - [D. Changelog / Versionshistorie](#d-changelog--versionshistorie)

---

## 1. Einführung

### 1.1. Überblick und Ziele

Die Bestrebungen, die maximale Laufzeit öffentlicher TLS-Zertifikate zu verkürzen - gemäß dem Zeitplan des CA/Browser Forum auf 47 Tage bis 2029 -, machen die Zertifikatserneuerung von einer jährlichen Pflichtaufgabe zu etwas, das vollständig automatisiert sein muss, um überhaupt praktikabel zu bleiben. Das ACME-Protokoll (wie es von Let's Encrypt und anderen CAs verwendet wird) automatisiert die Ausstellung selbst, doch seine beiden Challenge-Typen setzen jeweils etwas voraus, das nicht immer gegeben ist: HTTP-01 erfordert, dass der Host, für den das Zertifikat bestimmt ist, aus dem Internet erreichbar ist und reines HTTP ausliefern kann, was zahlreiche interne oder Nicht-Web-Hosts ausschließt (Mailserver, interne Appliances, Firewalls); DNS-01 erfordert, dass derjenige, der das Zertifikat anfordert, einen TXT-Record in das autoritative DNS der Domain eintragen kann - was oft nicht dieselbe Partei oder dasselbe System ist wie der Host, der das Zertifikat tatsächlich verwenden wird. Zudem entscheiden sich Provider aus Sicherheitsgründen mitunter dagegen, direkten API-Zugriff bereitzustellen.

SSLCrtSrv existiert, um diese Lücke für Organisationen zu schließen, die Zertifikate auf mehr als einer Handvoll Hosts verwalten oder auf Hosts, die sie nicht vollständig kontrollieren - der typische Fall ist ein ISP oder Hosting-Provider, der Zertifikate an Kunden weiterverkauft und eine Möglichkeit benötigt, Zertifikate für viele Kunden-Domains auszugeben (und fortlaufend zu erneuern), ohne jedem Kunden-Host direkten Zugriff auf einen gemeinsam genutzten ACME-Account oder DNS-Zugangsdaten zu gewähren.

Seine Ziele, geordnet danach, wie direkt sie dieses Problem adressieren:

- **Zentrale Zertifikatsverwaltung** - ein einziger Bestand an Zertifikaten, unabhängig davon, ob sie über ACME ausgestellt oder manuell hochgeladen wurden, mit einer zentralen Stelle, an der ersichtlich ist, was gültig ist, was abläuft und was noch aussteht.
- **Zentrale Autorisierung pro Client** - ein Zertifikat (oder ein Satz von FQDNs) wird ausschließlich an einen Client-Host übergeben, den der Administrator ausdrücklich dafür autorisiert hat, und ein Client kann für mehrere voneinander unabhängige Multi-Domain-Zertifikate autorisiert werden.
- **Authentifizierte, verschlüsselte Verteilung** - ein Client-Host benötigt niemals direkte Zugangsdaten für den DNS-Provider oder den ACME-Account; er benötigt lediglich eine registrierte, authentifizierte Beziehung zum SSLCrtSrv-Server, über ein Protokoll, das jede Nachricht Ende-zu-Ende signiert und verschlüsselt.
- **Automatische Erneuerung** - sobald ein Zertifikat eingerichtet ist, hält SSLCrtSrv es bei herannahendem Ablauf ohne weiteres manuelles Eingreifen aktuell.

### 1.2. Hauptfunktionen

- Zentraler Zertifikatsbestand - manuell hochgeladene und per ACME ausgestellte Zertifikate liegen nebeneinander in einer Datenbank und lassen sich beide mit denselben Tools verwalten.
- Autorisierung pro Client und pro FQDN-Satz: Ein Administrator legt ausdrücklich fest, welche Client-Hosts welches Zertifikat abrufen dürfen, und ein Client kann für mehrere voneinander unabhängige Multi-Domain-Zertifikate autorisiert werden. Da dieses Rechtemodell pro Client und pro Zertifikat gilt (`TECHNICAL_REFERENCE.de.md` Abschnitt 3.3), kann ein Server beliebig viele unabhängig administrierte, einander nicht vertrauende Clients parallel bedienen - z. B. die verschiedenen Kunden eines ISP -, wobei jeder genau auf die ihm gewährten Zertifikate beschränkt ist und keinerlei Einblick in die Zertifikate oder Requests anderer Clients hat (siehe die Diskussion zur Mandantenfähigkeit in `TECHNICAL_REFERENCE.de.md` Abschnitt 1.7).
- Zertifikate können mehreren Clients zugewiesen werden, was den Erneuerungsaufwand reduziert, wenn ein Zertifikat mehrfach verwendet wird.
- Ein gegenseitig authentifiziertes, Ende-zu-Ende verschlüsseltes Client/Server-Protokoll über einen einfachen TCP-Socket - jede Nachricht wird von ihrem Absender signiert und für ihren Empfänger verschlüsselt, ohne Abhängigkeit von einer separaten Transportsicherheitsschicht.
- Automatisierte ACME-Ausstellung und -Erneuerung über `acme.sh` mittels DNS-01-Challenges - einschließlich eines CNAME-Delegationsverfahrens (siehe `TECHNICAL_REFERENCE.de.md` Abschnitt 2.5) für Organisationen, deren primäres DNS selbst keine dynamischen Updates akzeptieren kann.
- Überprüfung der DNS-Delegation, standardmäßig vor jedem Ausstellungs-/Erneuerungsversuch aktiv - erkennt einen fehlenden oder falsch konfigurierten CNAME-Eintrag, bevor er eine Erneuerung scheitern lässt.
- Verschlüsselung gespeicherter privater Zertifikatsschlüssel im Ruhezustand (at rest), mit einem Schlüsselpaar, das vollständig von den Transportschlüsseln für Client/Server getrennt ist.
- Optional private Schlüssel nur beim Client (CSR-Modus, Abschnitt 9.15): Ein Client erzeugt und behält seinen eigenen Schlüssel und sendet nur einen CSR, sodass der Server den privaten Schlüssel dieses Zertifikats nie besitzt. Standard bleiben serverseitige Schlüssel; der Modus wird pro Client und Zertifikat gewählt.
- Live-Reload der Konfigurationsdatei: Der Server überwacht seine eigene Konfigurationsdatei und startet sich bei Änderungen automatisch neu, ohne dass ein manueller Neustart oder die Unterstützung eines externen Supervisors erforderlich ist.
- Ein Vollbild-Terminal-Admin-Dashboard (`admintui`), das die alltägliche Zertifikats- und Client-Administration an einem Ort abdeckt, auf denselben zugrunde liegenden Funktionen aufbaut wie die spezialisierten CLIs und diese Vorgänge komfortabler macht als die Arbeit mit Kommandozeilenoptionen.
- Integrierte Client-Selbstaktualisierung: Der Server kann Client-Installationspakete bereitstellen (dateiformatunabhängig), und der Client kann nach einer neueren Version von sich selbst suchen und diese installieren.
- Paketiert sowohl als native Debian-Pakete (mit Client und Server in getrennt installierbaren Paketen) als auch als distributionsunabhängige Tarballs für alle anderen Systeme.
- Eine optionale, standardbasierte ACME-Server-Schnittstelle nach RFC 8555 (`scs-acme-server`, `TECHNICAL_REFERENCE.de.md` Abschnitt 2.7) neben dem nativen Protokoll - ermöglicht es ACME-Clients von Drittanbietern (certbot, `acme.sh`, Appliances mit integrierter ACME-Unterstützung), Zertifikate über denselben zentralen Bestand und denselben Admin-Freigabe-Workflow anzufordern, ganz ohne `client.py`-Installation auf dem betreffenden Host.

### 1.3. Systemkomponenten im Überblick

| Komponente | Konsolenbefehl | Rolle |
|---|---|---|
| `server.py` | `scs-server` | Der TCP-Server: Client-Registrierung, Anforderung/Abruf von Zertifikaten und Auslieferung des Client-Pakets über HTTP auf demselben Port. |
| `client.py` | `scs-client` | Läuft auf jedem Client-Host: registriert sich beim Server, fordert Zertifikate an und ruft sie ab und kann Updates von sich selbst abrufen. |
| `crtmanager.py` | `scs-crtmanager` | Serverseitiges CLI für den Zertifikatsbestand: Zertifikate auflisten, manuell hinzufügen/aktualisieren/löschen, ACME-Provider ändern. |
| `cltmanager.py` | `scs-cltmanager` | Serverseitiges CLI für die Client-Administration: Registrierungen bestätigen, Zertifikatsberechtigungen zuweisen/entziehen. |
| `crtrequest.py` | `scs-crtrequest` | Serverseitige Automatisierung, die `acme.sh` für Ausstellung/Erneuerung steuert, sowie die Prüfungen der DNS-Delegation. |
| `admintui` | `scs-admintui` | Vollbild-Terminal-Dashboard, das `crtmanager`/`cltmanager`/`crtrequest` in einer Oberfläche zusammenfasst. |
| `acme_server.py` | `scs-acme-server` | Optionaler, eigenständiger ACME-Protokoll-Server nach RFC 8555 für ACME-Clients von Drittanbietern (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.7) - nutzt dieselbe Datenbank wie alle oben genannten Komponenten. |

### 1.4. Terminologie und Glossar

- **ACME** - Automatic Certificate Management Environment, das Protokoll, das Let's Encrypt und andere CAs für die automatisierte Ausstellung von Zertifikaten verwenden.
- **DNS-01-Challenge** - der ACME-Challenge-Typ, der die Kontrolle über eine Domain mittels eines DNS-TXT-Records nachweist, im Gegensatz zum webserverbasierten Nachweis bei HTTP-01.
- **CNAME-Delegation** - das Verfahren dieses Projekts, um DNS-01-Challenges zu erfüllen, wenn das primäre DNS der Domain keine dynamischen Updates akzeptieren kann: Ein `CNAME`-Record delegiert den Challenge-Namen an einen Backend-DNS-Server, den `acme.sh` aktualisieren *kann* (siehe `TECHNICAL_REFERENCE.de.md` Abschnitt 2.5).
- **CHALLENGE_ALIAS** - die Ziel-Domain der Delegation, einmalig in `crtrequest_config.json` konfiguriert, auf die der CNAME-Eintrag jeder Domain verweist.
- **FQDNs (Satz)** - eine kommagetrennte Liste aus einem oder mehreren Domainnamen, die von einem einzelnen Zertifikat abgedeckt werden (ein SAN-Zertifikat); wird durchgängig als Bezeichner für „ein Zertifikat“ verwendet.
- **Client-ID** - der Bezeichner, unter dem sich ein Client-Host registriert; standardmäßig der eigene FQDN oder Hostname des Hosts.
- **Registration Secret** - ein gemeinsames Secret, das auf separatem Weg (out-of-band) verteilt wird und dessen Kenntnis ein Client nachweisen muss, bevor der Server seine Registrierung akzeptiert.
- **Beziehungsstatus** - der Zustand der Berechtigung eines Clients für einen FQDN-Satz: ausstehend/nicht zugewiesen oder freigegeben/aktiv - siehe `TECHNICAL_REFERENCE.de.md` Abschnitt 3.3.
- **Platzhalter-Zertifikat** - eine Zeile in der Tabelle `certificates`, die angelegt wird, bevor ein ACME-Ausstellungsversuch abgeschlossen ist, und automatisch entfernt wird, wenn dieser Versuch fehlschlägt, sodass sie nie als Phantomeintrag zurückbleibt.
- **Staging- vs. Produktionszertifikat** - ein Zertifikat aus der Testumgebung der CA (von Browsern nicht als vertrauenswürdig eingestuft, wird beim Testen verwendet, um Rate Limits auf den Produktionsservern zu vermeiden) im Gegensatz zu einem echten, vertrauenswürdigen Zertifikat.
- **acme.sh** - der ACME-Client eines Drittanbieters, den dieses Projekt als externen Prozess aufruft, um die eigentliche Ausstellung/Erneuerung der Zertifikate durchzuführen.
- **Identitäts-Schlüsselpaar vs. DB-Verschlüsselungs-Schlüsselpaar** - das eigene RSA-Schlüsselpaar des Clients bzw. Servers, das für das Netzwerkprotokoll verwendet wird, ist ein separates, eigenständiges Schlüsselpaar, getrennt von demjenigen, das ausschließlich zur Verschlüsselung privater Zertifikatsschlüssel im Ruhezustand dient (siehe `TECHNICAL_REFERENCE.de.md` Abschnitt 2.3).
- **`cert-<ID>`-Verzeichnis** - das eigene, isolierte `acme.sh`-Arbeitsverzeichnis jedes Zertifikats, benannt nach dessen Zeilen-ID in der Datenbank.
- **ACME-Account** - eine `Client`-Zeile mit `client_kind='acme'` (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.7.3), angelegt durch den `new-account`-Aufruf eines ACME-Clients eines Drittanbieters - das Gegenstück eines klassischen registrierten Clients im ACME-Protokoll, identifiziert durch seinen JWK-Thumbprint nach RFC 7638 anstelle eines Paares aus `client_id` und Schlüsselpaar.
- **JWK-Thumbprint nach RFC 7638** - ein deterministischer Hash des öffentlichen Schlüssels eines ACME-Accounts, der als dessen kanonische Identität zur Out-of-band-Verifizierung vor `cltmanager.py acme_confirm` dient (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.7.4 / Abschnitt 9.10) - das Gegenstück im ACME-Protokoll zum Public-Key-Fingerprint des klassischen Protokolls (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.3.4).

---

## 2. Voraussetzungen

### 2.1. Unterstützte Betriebssysteme

Linux ist die unterstützte und getestete Plattform für alle Komponenten und die einzige, auf der der Server überhaupt lauffähig ist: Die Live-Reload-Funktion der Konfigurationsdatei von `server.py` (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.6) nutzt direkt die Linux-API `inotify` (über einen kleinen `ctypes`-Wrapper, nicht über eine portable Bibliothek), sodass `scs-server` seinen Datei-Watcher auf keinem Nicht-Linux-Betriebssystem starten kann. Für Linux-Hosts stehen derzeit zwei Installationswege zur Verfügung:

- **Debian/Ubuntu**, über die nativen `.deb`-Pakete (Abschnitt 4.1) - der primäre, aktiv gepflegte Verteilungsmechanismus, einschließlich einer `systemd`-Service-Unit und der Einrichtung eines dedizierten Systembenutzers.
- **Jede andere Linux-Distribution**, über die distributionsunabhängigen Tarballs, die von `build-tarballs.py` erstellt werden (Abschnitt 4.2) - reiner Python-Quellcode plus eine `requirements.txt`, ohne Beteiligung von `dpkg`/`rpm`.

Der Client (`client.py`) läuft auch unter **Windows** (64 Bit, Windows 10 / Windows Server 2016 oder neuer), als eigenständiges `scs-client.exe`, das keine Python-Installation braucht (Abschnitt 4.8). Unter Windows liegt seine Konfiguration in `%ProgramData%\sslcrtsrv` und ist durch ACLs statt Dateimodi geschützt (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.3.5). Andere POSIX-artige Systeme sind weder getestet noch paketiert.

### 2.2. Python-Version und Laufzeitabhängigkeiten

SSLCrtSrv erfordert **Python 3.9 oder neuer** (`python_requires` in `setup.cfg`). Die Abhängigkeiten sind so aufgeteilt, dass ein Client-Host niemals die umfangreicheren, nur für den Server benötigten Bibliotheken installieren muss:

| Paket | Benötigt von | Zweck |
|---|---|---|
| `cryptography` | Client und Server | RSA-Schlüsselpaare, Signieren, Verschlüsselung, PEM-Parsing |
| `rich` | Server; auf dem Client **optional** | Formatierte Konsolen-/Tabellenausgabe |
| `sqlalchemy` | nur Server | ORM-Zugriff auf die Datenbank (`TECHNICAL_REFERENCE.de.md` Abschnitt 3) |
| `alembic` | nur Server | Schema-Migrationen, nur von `scs-dbmigrate` verwendet (Abschnitt 6.8) |
| `textual` | nur Server | Terminal-Dashboard von `admintui` |
| `pytz` | nur Server | Zeitzonenbehandlung bei der Berechnung der Zertifikatsgültigkeit |
| `PyMySQL` | nur Server, **optional** | Nur erforderlich, wenn das Datenbank-Backend `mysql` konfiguriert ist (`TECHNICAL_REFERENCE.de.md` Abschnitt 3.5) |
| `psycopg2` | nur Server, **optional** | Nur erforderlich, wenn das Datenbank-Backend `postgresql` konfiguriert ist (`TECHNICAL_REFERENCE.de.md` Abschnitt 3.5) |
| `josepy` | nur Server, **optional** | Nur erforderlich, um `scs-acme-server` zu betreiben (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.7 / Abschnitt 4.6) - JWK/JWS-Verarbeitung für das Protokoll nach RFC 8555. Extra `acme` in `setup.cfg` / `Suggests:` `python3-josepy` bei Debian. |
| `maxminddb` | nur Server, **optional** | Nur erforderlich, wenn `geoip_backend` `"maxmind"` ist (der Standard) und `geoip_database_path` konfiguriert ist (Abschnitt 9.13) - liest MaxMind-DB-Dateien (`.mmdb`). Extra `maxmind` in `setup.cfg` / `Suggests:` `python3-maxminddb` im Debian-Paket. |
| `IP2Location` | nur Server, **optional** | Nur erforderlich, wenn `geoip_backend` `"ip2location"` ist und `geoip_database_path` konfiguriert ist (Abschnitt 9.13) - liest IP2Location-Dateien (`.BIN`). Extra `ip2location` in `setup.cfg`; **für dieses Paket gibt es kein Debian-Paket** - installieren Sie es mit `pip` in die Umgebung, in der `scs-server`/`scs-acme-server` laufen, auch bei einer `.deb`-Installation. |

Für den SQLite-Standard ist kein externer Datenbankserver erforderlich - der gesamte serverseitige Zustand liegt in einer einzigen Datei, auf die über SQLAlchemy zugegriffen wird (`TECHNICAL_REFERENCE.de.md` Abschnitt 3); MySQL/MariaDB und PostgreSQL werden ebenfalls unterstützt (`TECHNICAL_REFERENCE.de.md` Abschnitt 3.5), für Deployments, die bereits eine solche Datenbank betreiben. Für `textual` ist keine Mindestversion festgelegt, die über das hinausgeht, was pip auflöst; der Code des Admin-Dashboards ist bewusst so geschrieben, dass er auch die älteren `textual`-Releases toleriert, die Debian/Ubuntu paketieren (an mehreren Stellen in `admintui` werden API-Unterschiede zwischen alten und neuen `textual`-Versionen explizit umgangen), sodass er erwartungsgemäß sowohl mit dem Debian-Paket `python3-textual` als auch mit einer neueren Version von PyPI funktioniert.

`crtmanager.py`/`cltmanager.py`/`admintui` (alle serverseitig) erfordern `rich` zwingend. `client.py` ist die einzige Ausnahme: Es importiert `rich` in einem `try`/`except` und greift für seine `listcerts`/`info`-Tabellen auf einfachen Text mit fester Breite zurück, wenn `rich` nicht installiert ist, sodass ein Client-Host tatsächlich nur `cryptography` benötigt (Abschnitt 2.5) - `rich` ist dort eine Annehmlichkeit für schönere Ausgaben, keine Voraussetzung.

### 2.3. Externe Tools

#### 2.3.1. acme.sh

[`acme.sh`](https://github.com/acmesh-official/acme.sh) ist der ACME-Client eines Drittanbieters, den `crtrequest.py` als externen Prozess aufruft, um die eigentliche Ausstellung und Erneuerung der Zertifikate durchzuführen. Er wird **nur** benötigt, wenn Sie überhaupt ACME-Automatisierung verwenden möchten - Zertifikate, die manuell über `crtmanager.py addlocal`/`update` hinzugefügt werden, berühren `acme.sh` nie, ebenso wenig wie das Client/Server-Protokoll selbst.

`acme.sh` ist nicht für Debian paketiert und muss separat installiert werden (es ist beim Paket `sslcrtsrv-server` nur als `Recommends:` aufgeführt, nicht als harte Abhängigkeit). Die Einstellung `ACME_SH_PATH` in `crtrequest_config.json` verweist darauf, falls es sich nicht bereits im `PATH` befindet.

#### 2.3.2. dig / dnsutils

Das Kommandozeilen-Tool `dig` wird für die Prüfung der DNS-Delegation durch `crtrequest.py` benötigt (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.5.2), die es als externen Prozess aufruft, um die DNS-Delegation zu verifizieren - standardmäßig vor jedem Ausstellungs-/Erneuerungsversuch aktiv und über `--check-dns-only` auch eigenständig nutzbar. Wenn stets `--no-check-dns` übergeben wird (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.5.2), wird `dig` überhaupt nicht benötigt. Unter Debian/Ubuntu wird es vom Paket `bind9-dnsutils` bereitgestellt (bei `sslcrtsrv-server` ebenfalls nur ein `Recommends:`, keine harte Abhängigkeit).

#### 2.3.3. DNS-Backend (z. B. PowerDNS)

Wenn Sie ACME-DNS-01-Automatisierung verwenden möchten, benötigen Sie einen DNS-Server, den `acme.sh` programmatisch aktualisieren kann, um die Challenge zu erfüllen. `acme.sh` selbst bringt Dutzende von DNS-Provider-Hooks mit (Cloudflare, Route53 und viele andere), doch `crtrequest.py` bindet derzeit genau einen davon an und wurde ausschließlich mit diesem getestet: **PowerDNS** (oder etwas, das eine kompatible HTTP-API bereitstellt) - es verwendet fest codiert den Hook `dns_pdns` von `acme.sh` (`--dns dns_pdns`) und erwartet, dass `DNS_PROVIDER_CONFIG` in `crtrequest_config.json` genau `PDNS_Url`, `PDNS_ServerId` und `PDNS_Token` als entsprechende Umgebungsvariablen liefert. Dies ist eine Einschränkung der aktuellen Implementierung bzw. der Tests, keine architektonische - die Anbindung eines anderen `acme.sh`-Hooks würde bedeuten, den Hook-Namen und die von ihm erwarteten Umgebungsvariablen konfigurierbar zu machen, anstatt der fest codierten Werte `dns_pdns`/`PDNS_*`, eine recht überschaubare Codeänderung (`request_new_certificate()` in `crtrequest.py`) statt einer Neukonzeption; im aktuell ausgelieferten Stand ist PowerDNS jedoch die einzige unterstützte und getestete Option.

Dies muss **nicht** der tatsächliche primäre/autoritative DNS-Server Ihrer Domains sein - `TECHNICAL_REFERENCE.de.md` Abschnitt 2.5 beschreibt ein CNAME-Delegationsdesign speziell für Organisationen, deren primäres DNS keine dynamischen Updates akzeptieren kann oder von einer anderen Organisation betrieben wird; dabei verwaltet die PowerDNS-Instanz stets nur eine kleine, dedizierte delegierte Subzone.

### 2.4. Anforderungen an den Server-Host

- Ein Linux-Host (Abschnitt 2.1), idealerweise mit `systemd`, wenn Sie die mitgelieferte Service-Unit verwenden möchten.
- Python 3.9+ mit installierten Server-Abhängigkeiten (Abschnitt 2.2) - wird vom Debian-Paket `sslcrtsrv-server` automatisch erledigt.
- Das Dienstprogramm `adduser` (einmalig bei der Paketinstallation verwendet, um einen dedizierten Systembenutzer bzw. eine Systemgruppe `sslcrtsrv` anzulegen) - ein hartes `Depends:` des Debian-Pakets.
- Beschreibbare Verzeichnisse `/etc/sslcrtsrv` und `/opt/sslcrtsrv` (oder wohin auch immer `--config`/`--datadir`/`--certdir` stattdessen verweisen) - werden von `scs-server init` automatisch angelegt.
- Ein eingehender TCP-Port (Standard `5514`), der von jedem Client-Host erreichbar ist, der sich bei diesem Server registrieren wird.
- Bei Verwendung von ACME-Automatisierung: ausgehende Verbindungen zum Endpunkt der ACME-CA und zur API des DNS-Backends (Abschnitt 2.3.3).
- Beim Betrieb von `scs-acme-server` (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.7 / Abschnitt 4.6): ein vorgeschalteter, TLS-terminierender Reverse Proxy, der von den ACME-Clients von Drittanbietern erreichbar ist, die ihn nutzen werden, sowie das installierte Paket `python3-josepy`.
- Bei Verwendung der GeoIP-Zugriffskontrolle (Abschnitt 9.13): das installierte Paket `python3-maxminddb` (oder `IP2Location` über `pip`, wenn stattdessen dieses Backend verwendet wird) sowie eine GeoIP-Datenbankdatei, die Sie selbst bereitstellen - beides wird nicht mitgeliefert.
- Bei Verwendung von Admin-Benachrichtigungen (Abschnitt 10): ausgehende Verbindungen zu dem, womit der jeweils konfigurierte Notifier tatsächlich kommuniziert - ein SMTP-Server für `email` oder HTTPS zur jeweiligen API für alles andere (`webhook` und alles, was darauf aufbaut, Pushover, Pushsafer, Gotify, ntfy).
- **Syslog-Logging (Abschnitt 10.6)** funktioniert sofort ohne zusätzliche Voraussetzungen - wenn nichts konfiguriert ist, wird lediglich ein lokaler Syslog-Daemon benötigt, der auf `/dev/log` lauscht (was auf praktisch jeder gängigen Linux-Distribution bzw. jedem Init-System bereits der Fall ist); ist `syslog_host` gesetzt, stattdessen ausgehende UDP-Verbindungen zu diesem Host/Port. Beides ist nicht zwingend erforderlich - ein Host ganz ohne lokalen Syslog-Daemon (z. B. manche minimalen Container) startet und läuft dennoch normal und greift mit einer einzigen Warnung auf reines Konsolen-Logging zurück.

### 2.5. Anforderungen an den Client-Host

- Python 3.9+ mit installiertem `cryptography` (Abschnitt 2.2) - keine Datenbank-Engine und keine Terminal-UI-Bibliothek erforderlich. `rich` ist optional: Installieren Sie es zusätzlich für formatierte `listcerts`/`info`-Tabellen oder lassen Sie es weg, um eine Klartext-Ausgabe als Fallback zu erhalten.
- Ausgehende TCP-Verbindungen zum Host und Port des Servers.
- Ein beschreibbarer Speicherort für `client_config.json` und für die Datei-Pfade für Schlüssel, Zertifikat und Intermediate, die an `client.py retrieve` übergeben werden.
- Wenn in `client_config.json` ein Eintrag `notifiers`/`notification_routing` konfiguriert ist (Abschnitt 10.3.1): ausgehende Verbindungen zu dem, womit dieser Notifier tatsächlich kommuniziert, analog zum serverseitigen Hinweis in Abschnitt 2.4 - dies ist eine vollständig separate Notifier-Konfiguration, unabhängig von der des Servers, und der Client-Host benötigt ansonsten keinerlei SMTP-/HTTPS-Zugriff.

Unter Windows bringt das Paket `scs-client.exe` (Abschnitt 4.8) Python und `cryptography` mit; sonst muss nichts installiert werden.

Client-Hosts sind bewusst schlank gehalten: Auf Client-Seite gibt es keine lokale Datenbank, kein Admin-Dashboard und überhaupt keinen ACME-Client - ein Client-Host muss ausschließlich das Client/Server-Protokoll sprechen (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.2).

### 2.6. Optionale Komponenten

#### 2.6.1. systemd

Das Debian-Paket `sslcrtsrv-server` liefert eine Unit `sslcrtsrv-server.service` mit, diese ist jedoch **standardmäßig nicht aktiviert** - sie setzt voraus, dass `scs-server init` zuvor bereits eine funktionsfähige Konfigurationsdatei erzeugt hat (die Bedingung `ConditionPathExists` der Unit prüft auf `server_config.json`, bevor überhaupt ein Startversuch unternommen wird). Nach der Aktivierung startet `systemd` den Dienst bei einem Fehler automatisch neu (`Restart=on-failure`, `RestartSec=5`).

`systemd` ist eine Annehmlichkeit, keine Voraussetzung: Die Live-Reload-Funktion der Konfigurationsdatei (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.6) sorgt bereits dafür, dass `scs-server` sich bei Änderungen seiner Konfigurationsdatei an Ort und Stelle selbst neu startet, unabhängig von einem Prozess-Supervisor, und `scs-server` kann ebenso gut direkt oder unter einem anderen Supervisor (z. B. der eigenen Restart-Policy einer Container-Laufzeitumgebung) auf jedem Linux-Host betrieben werden.

---

---

## 3. Architektur und technisches Design

Dieser Abschnitt - das Übertragungsformat des Netzwerkprotokolls, das Verschlüsselungs- und Sicherheitsmodell, die Interna des Zertifikatslebenszyklus, das DNS-01-Delegationsdesign und die eigene Architektur des ACME-Servers - wurde nach `TECHNICAL_REFERENCE.de.md` Abschnitt 2 verschoben. Es handelt sich um Hintergrundmaterial zum Verständnis, *wie* das System intern funktioniert; nichts im übrigen Handbuch setzt voraus, dass Sie ihn zuvor gelesen haben.

---

## 4. Installation und Deployment

### 4.1. Debian-Pakete

Der Quellbaum erzeugt mit einem einzigen `dpkg-buildpackage`-Lauf zwei Binärpakete - ein Repository mit vorgefertigten Paketen gibt es nicht; die Verteilung erfolgt über das Bauen aus dem Quellcode (oder aus einem Release-Tarball dieses Repositorys).

Zum Bauen erzeugt im Wurzelverzeichnis des Repositorys, bei installierten Build-Depends (`debhelper-compat (= 13)`, `dh-python`, `python3-all`, `python3-setuptools`), der Befehl

```
dpkg-buildpackage -us -uc -b
```

die Pakete `../sslcrtsrv-client_<version>-1_all.deb` und `../sslcrtsrv-server_<version>-1_all.deb`. `debian/rules` verweigert den Build vollständig, wenn die Version in `debian/changelog` nicht mit `sslcrtsrv.__version__` übereinstimmt (Abschnitt 2.6 von `TECHNICAL_REFERENCE.de.md`), sodass eine Erhöhung der Code-Version und ein fehlender Changelog-Eintrag nicht unbemerkt gemeinsam ausgeliefert werden können.

#### 4.1.1. sslcrtsrv-server

Hängt von `sslcrtsrv-client` ab (die Installation zieht das Client-Paket also mit, da das Server-Paket nur das enthält, was *zusätzlich* zum Client benötigt wird - welche Dateien genau in welchem Paket liegen, beschreibt Abschnitt 8.1), außerdem von `python3-sqlalchemy`, `python3-textual`, `python3-pytz`, `python3-rich` und `adduser`. `python3-rich` ist hier aufgeführt (und nicht bei `sslcrtsrv-client`), weil `crtmanager.py`/`cltmanager.py`/`admintui` es zwingend benötigen, anders als `client.py` (Abschnitt 2.2). Empfohlen (keine harten Abhängigkeiten) werden `acme.sh` und `bind9-dnsutils` (Abschnitt 2.3). Die Installation:

- Legt zwei Systembenutzer an (`adduser --system --group`): `sslcrtsrv`, unter dem die aus dem Netz erreichbaren Dienste `scs-server`/`scs-acme-server` laufen, und `sslcrtsrv-issuer`, unter dem `crtrequest.py` läuft und der als einziges Konto die Zugangsdaten für die DNS-API und die `acme.sh`-Verzeichnisse der einzelnen Zertifikate besitzt. `sslcrtsrv-issuer` ist außerdem Mitglied der Gruppe `sslcrtsrv`, für die gemeinsame Datenbank und das Log-Verzeichnis.
- Legt `/etc/sslcrtsrv`, `/opt/sslcrtsrv`, `/opt/sslcrtsrv/logs` und `/opt/sslcrtsrv/certs` an, sofern noch nicht vorhanden, und setzt bei jeder Installation bzw. jedem Upgrade deren Eigentümer und Modi (Abschnitt 8.1).
- Liefert die systemd-Units `sslcrtsrv-server.service`, `sslcrtsrv-acme-server.service` und `sslcrtsrv-crtrequest.service` mit zugehörigem `.timer` und `.path` mit, aktiviert oder startet sie aber nicht (Abschnitt 4.4).
- Installiert `scs-server`, `scs-crtmanager`, `scs-cltmanager`, `scs-crtrequest` und `scs-admintui`.

Zu diesem Zeitpunkt ist noch nichts nutzbar - `scs-server init` (Abschnitt 4.3.1) muss noch einmalig ausgeführt werden.

#### 4.1.2. sslcrtsrv-client

Hängt nur von `python3-cryptography` ab - keine Datenbank-Engine, keine Terminal-UI-Bibliothek. `python3-rich` ist ein `Recommends:`, keine harte Abhängigkeit (Abschnitt 2.2): Ohne das Paket greift `scs-client` bei `listcerts`/`info` auf reine Textausgabe zurück. Installiert das Konsolenskript `scs-client` sowie das gemeinsame Python-Paket `sslcrtsrv`/`sslcrtsrv.common`, aus dem beide Pakete gebaut werden. Installieren Sie auf jedem Host, der sich nur bei einem Server registrieren und Zertifikate abrufen muss, ausschließlich dieses Paket, niemals `sslcrtsrv-server`.

### 4.2. Generische (distributionsunabhängige) Tarballs

Für jeden Linux-Host, der nicht auf Debian/Ubuntu basiert (Abschnitt 2.1), erzeugt `build-tarballs.py` (ausgeführt im Wurzelverzeichnis des Repositorys, auf einem beliebigen Host mit ausgechecktem Quellcode) reine Quellarchive statt `.deb`-Paketen:

```
python3 build-tarballs.py [--output-dir DIR]
```

schreibt `sslcrtsrv-client-<version>-generic.tar.gz` und `sslcrtsrv-server-<version>-generic.tar.gz` nach `DIR` (Standard: `dist/`). Der gesamte Inhalt jedes Archivs wird aus denselben maßgeblichen Quellen *abgeleitet*, die auch die Debian-Paketierung verwendet - `debian/*.install` für die Aufteilung der Dateien, `setup.cfg` für Abhängigkeiten, Namen der Konsolenskripte und deren Zielmodule, `sslcrtsrv.__version__` für die Version - sodass die beiden Paketierungswege nicht auseinanderlaufen können. Jedes Archiv enthält das Paket `sslcrtsrv/` (direkt an Ort und Stelle importierbar - ohne eigenen Installationsschritt), eine `requirements.txt`, ein Verzeichnis `bin/` mit Wrapper-Skripten (siehe unten) sowie eine `USAGE.txt`, die die Befehle auflistet, die das jeweilige Archiv tatsächlich enthält.

Zur Verwendung: Entpacken Sie das Archiv, legen Sie eine virtuelle Umgebung an und installieren Sie die Abhängigkeiten -

```
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./bin/scs-server init ...
```

`bin/` enthält pro Konsolenbefehl, den das Archiv mitliefert, einen kleinen Shell-Wrapper (`scs-server`, `scs-client`, `scs-crtmanager`, ... - mit denselben Namen und demselben Verhalten wie die Befehle, die das entsprechende Debian-Paket nach `/usr/bin` installiert, sodass ein für die eine Variante geschriebenes Skript unverändert mit der anderen funktioniert). Jeder Wrapper ermittelt seinen eigenen Speicherort, verwendet `./venv/bin/python3`, falls direkt daneben eine venv angelegt wurde (wie in den obigen Einrichtungsschritten), greift andernfalls auf das `python3` im `PATH` zurück und führt dann `python3 -m sslcrtsrv.<module> "$@"` aus - gleichwertig zum direkten Aufruf dieser `-m`-Form und ein direkter Ersatz dafür. Nehmen Sie entweder `bin/` in den `PATH` auf oder rufen Sie die Wrapper über ihren vollständigen/relativen Pfad auf (`./bin/scs-client ...`) - beides funktioniert identisch und aus jedem Arbeitsverzeichnis, da der Wrapper den Speicherort des Archivs selbst bestimmt, statt sich auf das `cwd` des Aufrufers zu verlassen. Eine systemd-Unit, einen eigenen Systembenutzer oder eine automatische Einrichtung von Verzeichnissen/Berechtigungen gibt es hier weiterhin nicht - all das (Abschnitt 2.3.5 von `TECHNICAL_REFERENCE.de.md`) müssen Sie bei Bedarf von Hand erledigen.

### 4.3. Schritt-für-Schritt-Ersteinrichtung

Diese Anleitung geht von den Debian-Paketen aus; bei einer Tarball-Installation funktioniert jeder der folgenden `scs-<name>`-Befehle unverändert über den Wrapper `bin/scs-<name>` des jeweiligen Archivs (Abschnitt 4.2, z. B. `./bin/scs-server init ...` statt `sudo scs-server init ...` - lassen Sie dabei auch das `sudo` weg, sofern Sie nicht bewusst als passender Systembenutzer arbeiten); legen Sie außerdem zuerst `/etc/sslcrtsrv`/`/opt/sslcrtsrv` (bzw. die per `--config`/`--datadir`/`--certdir` übergebenen Pfade) selbst an.

#### 4.3.1. Server-Initialisierung

1. **Konfiguration erstellen** (als `root` oder als Benutzer, dem `/etc/sslcrtsrv` bereits gehört - siehe Abschnitt 2.3.5 von `TECHNICAL_REFERENCE.de.md`):

   ```
   sudo scs-server init --registration-secret <secret> \
       [--listen 0.0.0.0] [--port 5514] \
       [--default-acme-provider letsencrypt] \
       [--notifier admin-email:email:notification_recipient=admin@example.com,smtp_host=mail.example.com \
        --notify-on registration:admin-email --notify-on certificate_request:admin-email]
   ```

   Erzeugt das Identitäts-Schlüsselpaar des Servers (Abschnitt 2.3.1 von `TECHNICAL_REFERENCE.de.md`) und schreibt `server_config.json`. Wird `--registration-secret` weggelassen, wird ein Secret generiert und einmalig ausgegeben - notieren Sie es sofort, da es nie wieder angezeigt wird und den Client-Administratoren auf einem separaten Kanal (out-of-band) übermittelt werden muss (es lässt sich natürlich aus der Datei `server_config.json` auslesen). Wird `init` erneut gegen eine bestehende Konfigurationsdatei ausgeführt, fragt das Programm, ob die Datei vollständig überschrieben (neues Schlüsselpaar) oder nur die angegebenen Optionen aktualisiert werden sollen, wobei das bestehende Schlüsselpaar und das Registration Secret erhalten bleiben.

2. **Schlüsselpaar für die Datenbank-Verschlüsselung erzeugen** (einmalig; ebenfalls erforderlich, bevor überhaupt ein Zertifikat hinzugefügt oder ausgestellt werden kann - Abschnitt 2.3.3 von `TECHNICAL_REFERENCE.de.md`):

   ```
   sudo scs-crtmanager init-db-key
   ```

3. **Server starten** und prüfen, dass er fehlerfrei hochfährt:

   ```
   sudo scs-server
   ```

   (Abschnitt 4.4 beschreibt den Betrieb unter `systemd` anstelle des Vordergrundbetriebs.)

Damit ist der Server erreichbar, hat aber noch keine Clients und keine Zertifikate.

#### 4.3.2. Client-Initialisierung und Registrierung

Auf jedem Host, der Zertifikate benötigt:

1. **Client initialisieren** und auf den Server verweisen:

   ```
   scs-client init --server-host <server-host-or-ip> [--client-id <id>] [--server-port 5514]
   ```

   Erzeugt das eigene Identitäts-Schlüsselpaar des Clients (Abschnitt 2.3.1 von `TECHNICAL_REFERENCE.de.md`) und schreibt `client_config.json`. Ohne Angabe von `--client-id` wird standardmäßig der FQDN des Hosts verwendet.

2. **Beim Server registrieren**:

   ```
   scs-client register
   ```

   Bei Erfolg werden die Fingerprints der öffentlichen Schlüssel von Client und Server ausgegeben. **Notieren Sie diese oder vergleichen Sie sie auf einem separaten Kanal (out-of-band), bevor Sie den nächsten Schritt ausführen** - dies ist die einzige Stelle, an der ein kompromittiertes oder versehentlich falsch verwendetes Registration Secret sonst unbemerkt bliebe (Abschnitt 2.3.4 von `TECHNICAL_REFERENCE.de.md`).

3. **Registrierung auf der Server-Seite bestätigen**, nachdem Sie überprüft haben, dass die Fingerprints übereinstimmen:

   ```
   sudo scs-cltmanager confirm <client-id>
   ```

   (`scs-cltmanager` ohne Argumente listet zunächst die unbestätigten Registrierungen auf, falls die genaue Client-ID noch nicht bekannt ist.)

Der Client kann nun Zertifikate anfordern (Abschnitt 2.4.2 von `TECHNICAL_REFERENCE.de.md`):

```
scs-client request www.example.com,mail.example.com
```

die der Server-Administrator anschließend freigibt:

```
sudo scs-cltmanager assign <client-id> www.example.com,mail.example.com
```

Sobald für diese FQDN-Menge tatsächlich ein Zertifikat ausgestellt wurde (Abschnitt 2.4.3 von `TECHNICAL_REFERENCE.de.md`), ruft der Client es ab:

```
scs-client retrieve www.example.com,mail.example.com --key /etc/ssl/private/www.key --cert /etc/ssl/certs/www.crt --exec "systemctl reload nginx"
```

Bevor etwas geschrieben wird, prüft der Client das abgerufene Paket - Schlüssel und Zertifikat lassen sich korrekt einlesen, das Zertifikat passt zum Schlüssel, und jedes Zwischenzertifikat bildet eine korrekte Kette zum Zertifikat. Schlägt eine Prüfung fehl, wird keine Datei geschrieben, und was bereits am Zielort lag, bleibt unverändert.

Die Datei mit dem privaten Schlüssel (`--key` bzw. die von `--all` erzeugte Schlüsseldatei) wird unabhängig von der umask des Prozesses immer nur für den Eigentümer lesbar geschrieben (`0600`) - eine bereits vorhandene Datei unter diesem Pfad wird ebenfalls auf `0600` eingeschränkt. Zertifikat, Zwischenzertifikat und kombinierte Datei enthalten keinen privaten Schlüssel und behalten den Standardmodus der umask. Läuft ein Dienst, der den Schlüssel liest, unter einem anderen Benutzer als root, passen Sie Eigentümer oder Gruppe der Schlüsseldatei im `--exec`-Befehl an.

### 4.4. Verwaltung des systemd-Dienstes

```
sudo systemctl enable --now sslcrtsrv-server
```

aktiviert und startet die vom Debian-Paket mitgelieferte Unit `sslcrtsrv-server.service` (Abschnitt 4.1.1) - sie verweigert den Start, solange `server_config.json` nicht existiert (d. h. `scs-server init` noch nicht ausgeführt wurde). `systemctl status sslcrtsrv-server` / `journalctl -u sslcrtsrv-server` zeigen ihren Status und ihre Log-Ausgabe; bei einem Fehler startet sie sich automatisch neu (`Restart=on-failure`, `RestartSec=5`), unabhängig vom Live-Reload der Konfigurationsdatei, das in Abschnitt 2.6 von `TECHNICAL_REFERENCE.de.md` beschrieben ist.

Die Unit läuft nicht als `root`, sondern als eigener, unprivilegierter Systembenutzer `sslcrtsrv` (Abschnitt 4.1.1) - das Postinstall-Skript des Pakets macht diesen Benutzer zum tatsächlichen Eigentümer von `/etc/sslcrtsrv`/`/opt/sslcrtsrv` (nicht nur zum Gruppenmitglied), gerade damit der Server dort seine eigenen Dateien (`keysrv.db`, Logdateien, ...) ohne Root-Rechte anlegen und verwalten kann. `sslcrtsrv-acme-server.service` läuft auf dieselbe Weise.

**Die Zertifikatsausstellung** (`crtrequest.py`) hat eigene Units, die als `sslcrtsrv-issuer` laufen:

```
sudo systemctl enable --now sslcrtsrv-crtrequest.timer
sudo systemctl enable --now sslcrtsrv-crtrequest.path
```

- `sslcrtsrv-crtrequest.timer` startet alle 10 Minuten einen Durchlauf (Abschnitt 9.3).
- `sslcrtsrv-crtrequest.path` startet einen Durchlauf direkt nach einem erfolgreichen ACME-`finalize`, sofern `acme_trigger_crtrequest_on_finalize` nicht `false` ist (Abschnitte 5.1/9.10) - nur zusammen mit `scs-acme-server` sinnvoll.

Beide starten den einmalig laufenden Dienst `sslcrtsrv-crtrequest.service` (`scs-crtrequest --notify`), der den Start verweigert, solange nicht sowohl `server_config.json` als auch `crtrequest_config.json` existieren; `journalctl -u sslcrtsrv-crtrequest` zeigt jeden Durchlauf.

**Wenn Sie einen Pfad von seinem Standardort wegverlegen** (`--datadir`/`data_dir`, `--certdir`/`cert_home_dir` oder `--config` selbst, wenn es auf etwas anderes als `/etc/sslcrtsrv/server_config.json` zeigt): Beide mitgelieferten Units setzen außerdem `ProtectSystem=strict` mit `ReadWritePaths=/opt/sslcrtsrv /etc/sslcrtsrv` (Abschnitt 9.14) - alles, was der Server schreiben muss und was nun *außerhalb* dieser beiden Pfade liegt, ist für ihn schreibgeschützt, und Start bzw. Schreibvorgänge schlagen fehl. Fügen Sie den neuen Pfad über ein Drop-in-Override hinzu, statt die paketierte Unit-Datei direkt zu bearbeiten (die sonst bei einem Paket-Upgrade überschrieben würde):
```
sudo systemctl edit sslcrtsrv-server
```
und ergänzen Sie
```ini
[Service]
ReadWritePaths=/opt/sslcrtsrv /etc/sslcrtsrv /your/custom/path
```
(wiederholen Sie dies auch für `sslcrtsrv-acme-server`, falls dieser ebenfalls betroffen ist - er teilt sich dasselbe `data_dir`/`BASE_CONFIG_DIR`). `sslcrtsrv-crtrequest.service` benötigt dasselbe Override bei einem verlegten `data_dir`/`cert_home_dir` (Standard ist `ReadWritePaths=/opt/sslcrtsrv`), und `sslcrtsrv-crtrequest.path` überwacht `/opt/sslcrtsrv/crtrequest.trigger` - lassen Sie dessen `PathModified=` mit `sudo systemctl edit sslcrtsrv-crtrequest.path` auf `<data_dir>/crtrequest.trigger` zeigen. Das Schlüsselpaar für die DB-Verschlüsselung ist das Einzige, was sich *niemals* verlegen lässt (es liegt unabhängig von `--datadir` immer unter `/etc/sslcrtsrv`, siehe Hinweis in Abschnitt 5.1) - es benötigt hier daher nie einen eigenen Eintrag.

### 4.5. Upgrade

- **Debian-Pakete**: Bauen Sie die `.deb`s der neuen Version (Abschnitt 4.1) und installieren Sie sie mit `dpkg -i` (oder `apt install ./sslcrtsrv-*.deb`, was auch neu hinzugekommene Abhängigkeiten auflöst). Bestehende Konfiguration, Datenbank und Zertifikate unter `/etc/sslcrtsrv`/`/opt/sslcrtsrv` bleiben bei einem Paket-Upgrade unangetastet - nur der installierte Python-Code und die Konsolenskripte ändern sich. Erwähnen die Release Notes der neuen Version eine Schemaänderung, führen Sie einmalig `scs-dbmigrate upgrade-schema` aus, bevor Sie den Server wieder starten (Abschnitt 6.8 / Abschnitt 3.5 von `TECHNICAL_REFERENCE.de.md`) - alle anderen Tools verweigern den Start gegen eine Datenbank, deren Schema älter ist als das jeweilige Tool, und geben eine klare Fehlermeldung aus, die hierher verweist, statt mittendrin auf verwirrende Weise zu scheitern.
- **Generische Tarballs**: Für den Server und die Admin-Tools gibt es keinen In-Place-Upgrade-Mechanismus - bauen und entpacken Sie den Tarball der neuen Version (Abschnitt 4.2) über dem alten (oder daneben) und installieren Sie dessen `requirements.txt` erneut in die virtuelle Umgebung, falls sich die Versionen der Abhängigkeiten geändert haben.
- **Speziell Clients** können sich auch ohne all das selbst aktualisieren, sofern der Server ein neueres Client-Paket in seinem Katalog veröffentlicht hat (Abschnitt 2.2.2 von `TECHNICAL_REFERENCE.de.md`):

  ```
  scs-client update --update-package <name> [--update-command "dpkg -i /tmp/downloaded.deb"]
  ```

  Dabei wird der Katalog des Servers geprüft, das Paket nur heruntergeladen, wenn es tatsächlich neuer ist als die eigene `sslcrtsrv.__version__` des laufenden Clients, und (sofern `--update-command` angegeben ist) anschließend dieser Befehl ausgeführt, um das Heruntergeladene tatsächlich zu installieren.

**Server, auf denen `crtrequest.py` als root lief** (die Cron-Zeile aus Abschnitt 9.3, `acme.sh` unter `/root` installiert): Das Paket-Upgrade übergibt die vorhandenen Zertifikatsverzeichnisse, `crtrequest_config.json` und `crtrequest.log` an `sslcrtsrv-issuer` und korrigiert Gruppe und Modus der gemeinsam genutzten Dateien, jeweils für die Standardpfade. Zwei Schritte bleiben manuell:

1. Verschieben Sie `acme.sh` aus jedem Home-Verzeichnis heraus - `sslcrtsrv-issuer` kann `/root` und `/home` nicht erreichen, und `sslcrtsrv-crtrequest.service` blendet sie aus (`ProtectHome=true`). Installieren Sie es an einen Systempfad und lassen Sie `ACME_SH_PATH` in `crtrequest_config.json` (Abschnitt 5.3) darauf zeigen, z. B. `./acme.sh --install --home /opt/acme.sh --nocron` und anschließend `"ACME_SH_PATH": "/opt/acme.sh/acme.sh"`. Jedes Zertifikat hält seinen gesamten `acme.sh`-Zustand in seinem eigenen Verzeichnis unter `cert_home_dir`, sonst muss also nichts verschoben werden. Das Paket gibt eine Warnung aus, solange `ACME_SH_PATH` noch in ein Home-Verzeichnis zeigt.
2. Bei verlegten Pfaden (`--datadir`/`--certdir`/`log_dir`) setzen Sie Eigentümer und Modi aus Abschnitt 8.1 von Hand.

Vorhandene Cron-Zeilen, die `scs-crtrequest` als root ausführen, funktionieren weiter - `crtrequest.py` wechselt selbst zu `sslcrtsrv-issuer` (Abschnitt 6.5) -, empfohlen wird aber der mitgelieferte Timer als Ersatz (Abschnitt 9.3).

### 4.6. ACME-Server-Einrichtung und Reverse Proxy

`scs-acme-server` (Abschnitt 2.7 von `TECHNICAL_REFERENCE.de.md` / Abschnitt 6.9) wird vom Paket `sslcrtsrv-server` installiert (Abschnitt 4.1.1), ist aber standardmäßig nicht aktiviert - er benötigt die eine zusätzliche Abhängigkeit des Extras `acme`, `python3-josepy` (im Debian-Paket ein `Suggests:`, kein hartes `Depends:` - Abschnitt 8.4 von `ACME_SERVER_DESIGN.md`), sowie zwei Konfigurationsfelder, bevor er überhaupt startet.

1. **`python3-josepy` installieren** (Debian: `apt install python3-josepy`; Tarball-/pip-Installation: `pip install sslcrtsrv[acme]` oder einfach `pip install josepy` in dieselbe virtuelle Umgebung).

2. **In `server_config.json` aktivieren**, entweder über `scs-server init`:

   ```
   sudo scs-server init --acme-enabled --acme-external-url https://ca.example.com/acme \
       [--acme-listen 127.0.0.1] [--acme-port 5580]
   ```

   oder über den Tab „Config“ von `admintui` (Abschnitt 7.6). `--acme-external-url` ist zwingend erforderlich, sobald `--acme-enabled` angegeben wird - es ist die von außen sichtbare Basis-URL, aus der jede ACME-Ressourcen-URL in jeder Antwort gebildet wird (niemals aus Request-Headern - siehe den Hinweis zum Reverse Proxy weiter unten), und muss daher exakt mit der Adresse übereinstimmen, die ein echter ACME-Client tatsächlich erreicht. `--acme-listen`/`--acme-port` (Standard `127.0.0.1`/`5580`) sind die *lokale* Adresse, an die sich `scs-acme-server` selbst hinter dem Reverse Proxy bindet - fast nie identisch mit dem öffentlichen Host/Port in `--acme-external-url`.

3. **Schalten Sie einen Reverse Proxy davor - dies ist zwingend, nicht optional.** `scs-acme-server` spricht reines HTTP und erwartet, ausschließlich über einen TLS-terminierenden Reverse Proxy erreicht zu werden, der sein ACME-Pfadpräfix unverändert direkt durchreicht. Ein minimales nginx-Beispiel, passend zu `--acme-external-url https://ca.example.com/acme` und den obigen Standardwerten:

   ```nginx
   location /acme/ {
       proxy_pass http://127.0.0.1:5580/acme/;
       proxy_set_header Host $host;
       # Do NOT set X-Forwarded-Proto/X-Forwarded-Host - scs-acme-server
       # deliberately never trusts these for URL reconstruction (`TECHNICAL_REFERENCE.de.md`'s Section 2.7.2's
       # "never from request headers" note); acme_external_url is the only
       # source of truth for the URLs it returns.
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_read_timeout 30s;
       proxy_buffering off;
       # A JWS-wrapped CSR (especially a multi-SAN order) is small by web
       # standards but larger than a typical API call:
       client_max_body_size 128k;
   }
   ```

   Die wesentlichen Anforderungen, die diese Konfiguration erfüllen muss, unabhängig von der tatsächlich verwendeten Proxy-Software: Die Request-Methode und `Content-Type: application/jose+json` müssen `scs-acme-server` Byte für Byte unverändert erreichen (einschließlich des leeren Bodys bei POST-as-GET), die Header `Replay-Nonce`/`Link`/`Retry-After` jeder Antwort müssen den Client unverändert erreichen, und Response-Caching muss deaktiviert bleiben (`scs-acme-server` sendet zwar bereits bei jeder Antwort `Cache-Control: no-store`, ein falsch konfigurierter gemeinsamer Cache davor könnte ohne diese Maßnahme jedoch trotzdem eine veraltete, bereits verbrauchte Nonce ausliefern).

   `X-Forwarded-For` wird oben für zwei Zwecke gesetzt, die beide optional sind und auf dieselbe Weise freigeschaltet werden: IP-Pinning (Abschnitt 2.7.4 von `TECHNICAL_REFERENCE.de.md` / Abschnitt 9.10) und die Quell-IP-Spalte des Access-Logs. Keiner von beiden hat überhaupt eine Wirkung, solange nicht auch `acme_trusted_proxy_ip` (Abschnitt 5.1) auf die eigene Adresse dieses Reverse Proxys gesetzt ist - ist der Wert nicht gesetzt (Standard), liest `scs-acme-server` diesen Header nie, egal was der Proxy sendet, und jede Log-Zeile/Pinning-Prüfung zeigt statt des echten Clients die eigene (oft Docker-interne) Adresse des Proxys.

4. **Begrenzen Sie `new-account`, `new-order` und `finalize` per Rate Limiting auf der Ebene des Reverse Proxys** (z. B. nginx `limit_req`) - `new-account` ist absichtlich offen (jeder Schlüssel kann sich selbst registrieren, genau wie die Registrierung des traditionellen Protokolls jedem Schlüssel offensteht - Abschnitt 2.3.4 von `TECHNICAL_REFERENCE.de.md`), daher ist dies die Ebene, die Missbrauch tatsächlich begrenzt; `scs-acme-server` selbst hat kein eingebautes Rate Limiting pro Endpunkt. Zwei automatische Bereinigungsmechanismen ergänzen dies auf Anwendungsebene; beide laufen ohne Zusatzaufwand im Rahmen des bestehenden Cron-Durchlaufs von `crtrequest.py` (Abschnitt 9.3/6.5) mit, statt einen separaten geplanten Job zu erfordern: Unbestätigte ACME-Accounts, die älter als `acme_unconfirmed_account_retention_days` (Standard 30) sind, werden gelöscht, und abgelaufene Orders werden invalidiert und ihre Verarbeitungssperren freigegeben.

5. **`scs-acme-server` starten (oder neu starten)**:

   ```
   sudo systemctl enable --now sslcrtsrv-acme-server
   ```

   - eine von `sslcrtsrv-server.service` (Abschnitt 4.4) getrennte systemd-Unit, da es sich um zwei unabhängige Prozesse mit unabhängigen Lebenszyklen handelt; dieselbe Bedingung `ConditionPathExists=server_config.json`, dieselbe Grundhaltung „standardmäßig nicht aktiviert“, dasselbe `Restart=on-failure`. Bei einer Tarball-Installation stattdessen: `./bin/scs-acme-server` (oder `python3 -m sslcrtsrv.acme_server`), mit derselben `--config`-Semantik wie bei allen anderen Tools (Abschnitt 4.2).

`scs-acme-server` teilt das Live-Reload-Verhalten von `server_config.json` (Abschnitt 2.6 von `TECHNICAL_REFERENCE.de.md`) - das Bearbeiten von `acme_*`-Feldern (oder von irgendetwas anderem in der Datei) startet den Prozess automatisch an Ort und Stelle neu, genau wie beim traditionellen Server und unabhängig von diesem (jeder Prozess überwacht die Datei und lädt sie eigenständig neu).

### 4.7. RPM-Pakete

Für RPM-basierte Distributionen (Fedora, RHEL/CentOS/Rocky/AlmaLinux und ähnliche) baut `packaging/rpm/sslcrtsrv.spec` dieselbe Aufteilung in `sslcrtsrv-client`/`sslcrtsrv-server` wie die Debian-Pakete (Abschnitt 4.1) - installieren Sie dasjenige, das zur Rolle dieses Hosts passt; `sslcrtsrv-server` hängt für den gemeinsamen Code von `sslcrtsrv-client` ab, genau wie das `Depends:` des Debian-Pakets `sslcrtsrv-server`. Gebaut wird mit:

```
rpmbuild --define "version <version>" -ba packaging/rpm/sslcrtsrv.spec
```

(erfordert zuvor installierte Pakete `rpm-build`, `python3-devel`, `python3-setuptools` und `python3-rpm-macros` - ein Quell-Tarball namens `sslcrtsrv-<version>.tar.gz` muss bereits in `~/rpmbuild/SOURCES/` liegen, z. B. über `git archive --prefix=sslcrtsrv-<version>/ -o ~/rpmbuild/SOURCES/sslcrtsrv-<version>.tar.gz HEAD`). Fertig gebaute `.rpm`s werden für jedes getaggte Release automatisch an dessen GitHub-Seite angehängt (siehe unten), zusammen mit den `.deb`s und den einfachen Tarballs (Abschnitt 4.2) - das Bauen aus der Spec-Datei von Hand ist nur für einen unveröffentlichten/lokalen Build nötig.

Dieselben systemd-Units, dieselben dedizierten Systembenutzer `sslcrtsrv`/`sslcrtsrv-issuer`, dieselbe Verzeichnisstruktur `/etc/sslcrtsrv`/`/opt/sslcrtsrv` mit denselben Eigentümern und Modi und derselbe Zustand „installiert, aber nicht aktiviert/gestartet“ wie beim Debian-Paket (Abschnitte 4.4/4.1.1/8.1) - das `%pre`-Scriptlet von `sslcrtsrv-server` legt die Benutzer an, das Paket besitzt die Verzeichnisse, und sein `%post`-Scriptlet korrigiert vorhandene Dateien, entsprechend `debian/sslcrtsrv-server.postinst`.

**Automatisierte Builds:** `.github/workflows/release.yml` baut die `.deb`s, diese RPM-Spec, die generischen Tarballs (Abschnitt 4.2), das Windows-Client-Zip (Abschnitt 4.8) und einen einfachen Quell-Tarball und hängt sie alle an das GitHub-Release für jeden gepushten Tag `v<version>` an (derselbe Tag, den `internal/tools/publish_public_repo.py` beim Veröffentlichen einer neuen Version anlegt) - für ein getaggtes Release muss nichts von Hand gebaut oder hochgeladen werden.

### 4.8. Windows-Client

Der Windows-Client ist `sslcrtsrv-client-windows-<version>-x64.zip`, an jedes GitHub-Release angehängt (Abschnitt 4.7) - ein eigenständiges `scs-client.exe` (mit PyInstaller gebaut, Python und `cryptography` enthalten) plus Installationsskripte. Von Hand unter Windows gebaut mit `python packaging\windows\build_windows.py` (benötigt `pip install cryptography rich pyinstaller`). Die Programmdatei ist nicht code-signiert, SmartScreen kann daher beim ersten Start warnen.

**Installation** - Zip entpacken und in dessen Ordner `sslcrtsrv-client` aus einer PowerShell mit Administratorrechten ausführen:

```
powershell -ExecutionPolicy Bypass -File .\install.ps1 -AddToPath
```

| Pfad | Inhalt |
|---|---|
| `C:\Program Files\sslcrtsrv\scs-client\scs-client.exe` | Der Client (`-InstallDir` ändert das Basisverzeichnis) |
| `C:\Program Files\sslcrtsrv\register-task.ps1`, `uninstall.ps1` | Hilfsskript für die Aufgabenplanung, Deinstallation |
| `%ProgramData%\sslcrtsrv\client_config.json` | Client-Konfiguration (Standard für `--config`) |
| `%ProgramData%\sslcrtsrv\client_<id>_*.pem`, `keys\` | Identitäts-Schlüsselpaar des Clients, clientseitige Schlüssel (CSR-Modus) |

`install.ps1` beschränkt `%ProgramData%\sslcrtsrv` auf SYSTEM und Administratoren; `scs-client` selbst setzt dieselbe ACL, zuzüglich des ausführenden Benutzers, auf jedes Verzeichnis und jede Schlüsseldatei, die er anlegt (`TECHNICAL_REFERENCE.de.md` Abschnitt 2.3.5). `install.ps1` aus einem neueren Zip aktualisiert eine Installation und behält die Konfiguration. Eingerichtet wird der Client aus einer Shell mit Administratorrechten, wie unter Linux (Abschnitt 4.3.2):

```
scs-client init --server-host certs.example.com --registration-secret <secret>
scs-client register
scs-client request www.example.com
```

**Zertifikate für Windows-Dienste** - IIS, RDP, Exchange und die meisten anderen Windows-Dienste beziehen ihr Zertifikat aus dem Windows-Zertifikatspeicher. `retrieve --pfx PATH` schreibt Schlüssel, Zertifikat und Intermediate in eine PKCS#12-Datei, die `--exec` importiert und bindet; `--exec` läuft über `cmd.exe` und erhält den Fingerabdruck (Thumbprint, SHA-1, Hex in Großbuchstaben) des neuen Zertifikats in `%SSLCRTSRV_CERT_THUMBPRINT%`:

```
scs-client retrieve www.example.com --pfx C:\certs\www.pfx --pfx-password-file C:\certs\www.pw ^
    --exec "powershell -NoProfile -ExecutionPolicy Bypass -File C:\certs\bind-iis.ps1"
```

mit `C:\certs\bind-iis.ps1`, zum Beispiel:

```
$pw = ConvertTo-SecureString (Get-Content C:\certs\www.pw -TotalCount 1) -AsPlainText -Force
Import-PfxCertificate -FilePath C:\certs\www.pfx -CertStoreLocation Cert:\LocalMachine\My -Password $pw | Out-Null
Import-Module WebAdministration
(Get-WebBinding -Name 'Default Web Site' -Protocol https).AddSslCertificate($env:SSLCRTSRV_CERT_THUMBPRINT, 'My')
```

Die PFX-Datei wird mit der ersten Zeile von `--pfx-password-file` verschlüsselt (AES-256), sonst mit `$SSLCRTSRV_PFX_PASSWORD`; ohne beides ist sie unverschlüsselt. In jedem Fall wird sie nur für den Eigentümer lesbar geschrieben, wie der PEM-Schlüssel. PEM-Dateien (`--key`, `--cert`, `--combined`, ...) funktionieren wie unter Linux, z. B. für nginx oder Apache unter Windows. `--pfx` gibt es auch unter Linux (Java-/Tomcat-Keystores), und die PFX-Datei gilt als vorhandenes Zertifikat für die Prüfung "bereits aktuell" (Exit `10`), wenn weder `--cert` noch `--combined` angegeben ist. `--service-check` (Abschnitt 9.16) behandelt die PFX-Datei wie jedes andere Ziel; nach einer Rücknahme erhält `--exec` den Fingerabdruck des vorherigen Zertifikats.

**Geplante Erneuerung** - statt cron eine tägliche Aufgabe der Aufgabenplanung, die als SYSTEM läuft:

```
& 'C:\Program Files\sslcrtsrv\register-task.ps1' -Name www `
    -Arguments 'retrieve www.example.com --pfx C:\certs\www.pfx --exec "..."'
```

legt `\sslcrtsrv\www` an (täglich um `-Time`, Standard `03:30`, plus bis zu `-RandomDelayMinutes`, Standard 60). `retrieve` lässt alles unverändert, solange das installierte Zertifikat aktuell ist; der tägliche Lauf wird also nur bei einer Erneuerung aktiv.

**Updates** - `scs-client update` erkennt den Pakettyp `windows` und sucht daher mit `"update_package_base": "sslcrtsrv-client"` nach `sslcrtsrv-client-windows` im Katalog des Servers (Abschnitt 9.9). Es lädt das Zip herunter; installiert wird es wie oben mit `install.ps1` - das laufende `scs-client.exe` kann sich nicht selbst ersetzen.

**Deinstallation** - `& 'C:\Program Files\sslcrtsrv\uninstall.ps1'` entfernt die geplanten Aufgaben unter `\sslcrtsrv\`, den PATH-Eintrag und das Programmverzeichnis; `%ProgramData%\sslcrtsrv` (Konfiguration und Schlüssel) bleibt erhalten, außer mit `-RemoveData`.

Server, `crtrequest.py` und die Admin-Werkzeuge laufen nur unter Linux; die Notifier des Clients (Abschnitt 10.3.1) funktionieren unter Windows. Von `--exec` importierte Zertifikate bleiben nach einer Erneuerung im Zertifikatspeicher; alte dort bei Bedarf entfernen.

---

## 5. Konfigurationsreferenz

Alle drei Konfigurationsdateien sind reines JSON und werden als Ganzes gelesen und neu geschrieben (Felder werden ausschließlich von den hier dokumentierten Tools einzeln zusammengeführt) - manuelles Bearbeiten ist sicher, solange das Ergebnis gültiges JSON bleibt, allerdings überschreiben die Schreibvorgänge von `init`/`admintui` bedenkenlos von Hand hinzugefügte Felder, die sie nicht kennen.

### 5.1. Server-Konfiguration (server_config.json)

Wird von `scs-server init` (Abschnitt 4.3.1) und vom Tab „Config“ von `admintui` geschrieben. Enthält das eigene Identitäts-Schlüsselpaar des Servers und sollte daher im gruppenweit freigegebenen, nicht für alle lesbaren Modus bleiben, der in Abschnitt 2.3.5 von `TECHNICAL_REFERENCE.de.md` beschrieben ist.

| Feld | Typ | Standardwert | Hinweise |
|---|---|---|---|
| `listen_address` | string | `0.0.0.0` | `--listen` |
| `port` | integer | `5514` | `--port` |
| `bind_also` | Array von Strings | *(fehlt, falls nichts konfiguriert)* | `["HOST:PORT", ...]` - ein Eintrag pro an `init` übergebenem `--bind-also HOST:PORT` (wiederholbar; jeder Aufruf fügt zu den bereits konfigurierten einen weiteren Eintrag hinzu, keiner wird ersetzt/entfernt). Jeder Eintrag öffnet einen zusätzlichen Listener, der genauso behandelt wird wie der primäre Listener `listen_address`/`port` (sowohl das signierte/verschlüsselte Protokoll als auch der reine HTTP-Downloadpfad) - siehe Abschnitt 2.1 von `TECHNICAL_REFERENCE.de.md`. Ein IPv6-Host muss in eckige Klammern gesetzt werden (`[::1]:5514`). Ein fehlerhafter Eintrag oder einer, dessen Bind fehlschlägt (z. B. weil der Port bereits belegt ist), wird beim Start protokolliert und übersprungen, ohne den Start des primären Listeners oder anderer `bind_also`-Einträge zu verhindern. |
| `allowed_networks` / `denied_networks` | Arrays von Strings | *(fehlt - keine Einschränkung)* | Zugriffskontrolle nach Netblock/Subnetz für den bzw. die eigenen Ports von `scs-server` - einzelne IPs oder CIDR-Bereiche (z. B. `"10.0.0.0/8"`, `"203.0.113.5"`, IPv4 oder IPv6), geprüft gegen die Adresse des direkten TCP-Peers, bevor mit einer neu angenommenen Verbindung irgendetwas anderes geschieht (Abschnitt 9.13). Nur manuell bearbeitbar. |
| `geoip_backend` | string | `"maxmind"` | `"maxmind"` oder `"ip2location"` - mit welcher Bibliothek bzw. in welchem Dateiformat `geoip_database_path` gelesen wird (Abschnitt 9.13). Von beiden Servern gemeinsam genutzt. Nur manuell bearbeitbar. |
| `geoip_database_path` | string | *(fehlt - GeoIP-Prüfungen deaktiviert)* | Pfad zu einer selbst bereitgestellten MaxMind-DB- (`.mmdb`) oder IP2Location-Datenbank (`.BIN`), je nach `geoip_backend`. Von beiden Servern gemeinsam genutzt; eine fehlende/unlesbare/beschädigte Datei deaktiviert die Länderprüfungen (protokolliert und per Benachrichtigung gemeldet), ohne die Netblock-ACL oder den Start zu beeinträchtigen (Abschnitt 9.13). Nur manuell bearbeitbar. |
| `allowed_countries` / `denied_countries` | Arrays von Strings | *(fehlt - keine Einschränkung)* | GeoIP-Zugriffskontrolle auf Länderebene für den/die eigenen Port(s) von `scs-server` - Ländercodes nach ISO 3166-1 alpha-2 (z. B. `"DE"`), ohne Beachtung der Groß-/Kleinschreibung abgeglichen mit dem aufgelösten Land des direkten TCP-Peers (Abschnitt 9.13). Nur manuell bearbeitbar. |
| `access_control_default` | string | `"allow"` | Worauf `scs-server` zurückfällt, wenn weder die Netblock- noch die GeoIP-ACL eine Aussage zu einer Adresse trifft: `"allow"` (keine Einschränkung) oder `"deny"` (Zugriff erfordert eine ausdrückliche Freigabe durch eine oder beide) (Abschnitt 9.13). Ein unbekannter Wert wird als `"allow"` behandelt. Nur manuell bearbeitbar. |
| `private_key` / `public_key` | PEM-Strings | *(generiert)* | Das Identitäts-Schlüsselpaar des Servers (Abschnitt 2.3.1 von `TECHNICAL_REFERENCE.de.md`) - wird durch erneutes Ausführen von `init` nie neu erzeugt, außer wenn ausdrücklich „overwrite“ gewählt wird. |
| `registration_secret` | string | *(generiert, einmalig ausgegeben)* | `--registration-secret` (Abschnitt 2.3.4 von `TECHNICAL_REFERENCE.de.md`). |
| `default_acme_provider` | string | `letsencrypt` | `--default-acme-provider`; pro Zertifikat über `crtmanager.py set-provider` überschreibbar. |
| `data_dir` | string | `/opt/sslcrtsrv` | `--datadir`; verlegt `keysrv.db` (siehe Hinweis unten) - verschiebt **nicht** das Schlüsselpaar für die DB-Verschlüsselung, das immer unter `/etc/sslcrtsrv` bleibt. |
| `cert_home_dir` | string | `/opt/sslcrtsrv/certs` | `--certdir`; Basisverzeichnis für das eigene `acme.sh`-Arbeitsverzeichnis `cert-<id>` jedes Zertifikats (Abschnitt 2.4.3 von `TECHNICAL_REFERENCE.de.md`). |
| `log_dir` | string | `/opt/sslcrtsrv/logs` | Verzeichnis für die eigene rotierende Log-Datei jedes Tools (`<tool>.log`, Abschnitt 10.6) - nur manuell bearbeitbar. Auf `""` oder `false` setzen, um das Logging in Dateien vollständig zu deaktivieren. |
| `log_max_bytes` | integer | `10485760` (10 MiB) | Rotiert die Log-Datei eines Tools, sobald sie diese Größe erreicht. Nur manuell bearbeitbar. |
| `log_backup_count` | integer | `5` | Wie viele rotierte Sicherungen pro Tool zusätzlich zur aktiven Log-Datei aufbewahrt werden. Nur manuell bearbeitbar. |
| `syslog_host` | string | *(fehlt - Logs gehen über `/dev/log` an den lokalen Syslog-Daemon)* | `--syslog-host`; sendet die Log-Ausgabe aller Tools stattdessen an einen entfernten Syslog-Server (Abschnitt 10.6). |
| `syslog_port` | integer | `514` | `--syslog-port`; wird nur verwendet, wenn `syslog_host` gesetzt ist. |
| `syslog_facility` | string | `daemon` | `--syslog-facility`; einer der Facility-Namen von Pythons `logging.handlers.SysLogHandler` (`daemon`, `local0`-`local7`, `user`, `mail`, ...) - gilt sowohl für lokales als auch für entferntes Logging. |
| `client_packages` | object | *(fehlt, falls nichts konfiguriert)* | `name -> {"path", "version", "description"}`, ein Eintrag pro an `init` übergebenem `--client-package NAME:PATH:VERSION[:DESCRIPTION]` (wiederholbar; jeder Aufruf legt einen Eintrag an oder aktualisiert ihn, bestehende andere Einträge bleiben unberührt). Wird über HTTP ausgeliefert (Abschnitt 2.2.2 von `TECHNICAL_REFERENCE.de.md`). |
| `notifiers` | object | *(fehlt, falls nichts konfiguriert)* | `name -> {"type", ...type fields}` - ein Eintrag pro an `init` übergebenem `--notifier NAME:TYPE:key=value[,...]` (wiederholbar, legt einen Eintrag an oder aktualisiert ihn) oder über den Tab „Notifiers“ von `admintui` (Abschnitt 7.8). Siehe Abschnitt 10.2. |
| `notification_routing` | object | *(fehlt, falls nichts konfiguriert)* | `event -> [notifier names]` - ein Eintrag pro an `init` übergebenem `--notify-on EVENT:NAME[,NAME...]` (wiederholbar, legt das Routing eines Events an oder aktualisiert es) oder über den Tab „Notifiers“ von `admintui`. Siehe Abschnitt 10.3. |
| `notification_rate_limit` | object | `{"max_notifications": 10, "window_seconds": 300}` | Globale Standardobergrenze für Benachrichtigungen pro Zeitfenster, angewendet auf jeden Notifier ohne spezifischere Überschreibung. `--notification-rate-limit`/`--notification-rate-limit-window`. Siehe Abschnitt 10.7. |
| `notification_rate_limits` | object | *(fehlt, falls nichts konfiguriert)* | `name -> {"max_notifications", "window_seconds"}` - Überschreibung des obigen globalen Standards pro Notifier-**Name**; jedes der beiden Felder kann auch allein angegeben werden. Ein Eintrag pro an `init` übergebenem `--notification-rate-limit-for NAME:MAX[:WINDOW]` (wiederholbar, legt eine benannte Überschreibung an oder aktualisiert sie). Siehe Abschnitt 10.7. |
| `database` | object | *(fehlt - Standard sqlite/`data_dir`)* | `{"backend": "sqlite"\|"mysql"\|"postgresql", "mysql"/"postgresql": {"host", "port", "user", "password", "database"}}` - siehe Abschnitt 3.5 von `TECHNICAL_REFERENCE.de.md`. `--db-backend`/`--db-host`/`--db-port`/`--db-user`/`--db-password`/`--db-name` oder der Tab „Config“ von `admintui`. |
| `acme_enabled` | boolean | `false` | `--acme-enabled`/`--no-acme-enabled` (Abschnitt 4.6/6.9) - `scs-acme-server` verweigert den Start, sofern dieser Wert nicht `true` ist **und** zusätzlich `acme_external_url` gesetzt ist. |
| `acme_external_url` | string | *(fehlt)* | `--acme-external-url` - die von außen sichtbare Basis-URL (hinter dem zwingend erforderlichen Reverse Proxy, Abschnitt 4.6), aus der jede ACME-Ressourcen-URL in jeder Antwort gebildet wird. Erforderlich, sobald `acme_enabled` auf `true` steht. |
| `acme_listen` | string | `127.0.0.1` | `--acme-listen` - die lokale Adresse, an die sich `scs-acme-server` selbst hinter dem Reverse Proxy bindet. |
| `acme_port` | integer | `5580` | `--acme-port` - der lokale Port, an den sich `scs-acme-server` selbst bindet. |
| `acme_nonce_ttl_seconds` | integer | `3600` | Wie lange eine ausgegebene, aber unbenutzte ACME-Nonce (Abschnitt 3.6 von `TECHNICAL_REFERENCE.de.md`) gültig bleibt. Dafür gibt es kein Feld in `init`/`admintui` - bearbeiten Sie die Datei manuell. |
| `acme_order_ttl_days` | integer | `7` | Wie lange eine Order im Status `pending`/`processing` verbleiben darf, bevor der Bereinigungsdurchlauf (Abschnitt 4.6, Punkt 4) sie invalidiert und ihre Verarbeitungssperre freigibt. Nur manuell bearbeitbar. |
| `acme_finalize_retry_after_seconds` | integer | `15` | Der `Retry-After`-Wert, der in einer `finalize`-Antwort gesendet wird, solange die Order noch im Status `processing` ist (Abschnitt 2.7.2 von `TECHNICAL_REFERENCE.de.md`) - also ungefähr, wie oft ein ACME-Client voraussichtlich abfragt. Bewusst kurz, damit Clients deutlich innerhalb ihres eigenen `finalize`-Timeouts (certbot: 90 Sekunden) erneut abfragen. Nur manuell bearbeitbar. |
| `acme_max_issuance_attempts` | integer | `20` | Wie viele fehlgeschlagene Ausstellungsversuche von `crtrequest.py` (Abschnitt 6.3/9.10) eine Order toleriert, bevor sie invalidiert und ihre Sperre freigegeben wird, mit begrenztem exponentiellem Backoff zwischen den Versuchen. Nur manuell bearbeitbar. |
| `acme_trigger_crtrequest_on_finalize` | boolean | `true` | Startet direkt nach jedem erfolgreichen `finalize` einen Durchlauf von `crtrequest.py`, statt auf den nächsten geplanten Durchlauf zu warten: `scs-acme-server` schreibt `<data_dir>/crtrequest.trigger` neu, das `sslcrtsrv-crtrequest.path` überwacht (Abschnitte 4.4/9.10). Ohne aktivierte Path-Unit wirkungslos (die Pakete aktivieren sie); der geplante Durchlauf bleibt für Erneuerungen, Bereinigung und Wiederholungen nötig. Mit `false` wird nur in geplanten Durchläufen ausgestellt. Nur manuell bearbeitbar. |
| `acme_undownloaded_limit` | integer | `2` | `finalize` wird abgelehnt (`429 rateLimited`, `Retry-After: 3600`, Administrator wird über das Event `error` benachrichtigt), sobald der Account so viele Zertifikate für dasselbe FQDNs-Set, ausgestellt innerhalb von `acme_undownloaded_window_days`, nie heruntergeladen hat - das Muster eines Clients, der das Warten auf `finalize` aufgibt und mit neuem Schlüssel von vorn beginnt, was sonst pro Lauf ein Upstream-Zertifikat kostet (Abschnitt 11). `0` schaltet die Prüfung ab. Nur manuell bearbeitbar. |
| `acme_undownloaded_window_days` | integer | `7` | Der Zeitraum, in dem `acme_undownloaded_limit` zählt (das Limit für doppelte Zertifikate bei Let's Encrypt zählt pro Woche). Nur manuell bearbeitbar. |
| `acme_unconfirmed_account_retention_days` | integer | `30` | Wie lange ein unbestätigter ACME-Account bestehen darf, bevor der Bereinigungsdurchlauf ihn löscht (Abschnitt 4.6, Punkt 4 / Abschnitt 8.5 von `ACME_SERVER_DESIGN.md`). Nur manuell bearbeitbar. |
| `acme_trusted_proxy_ip` | string | *(fehlt - `X-Forwarded-For` wird nie vertraut)* | Die eigene Adresse des Reverse Proxys - `X-Forwarded-For` wird sowohl für die Durchsetzung des IP-Pinnings als auch für die Quell-IP-Spalte des Access-Logs (Abschnitt 9.10) nur dann vertraut, wenn der direkte TCP-Peer eines Requests exakt dieser Adresse entspricht; andernfalls wird der Header ignoriert, unabhängig davon, was ein Client sendet. Nur manuell bearbeitbar. |
| `acme_allowed_networks` / `acme_denied_networks` | Arrays von Strings | *(fehlt - keine Einschränkung)* | Zugriffskontrolle nach Netblock/Subnetz für den eigenen Port von `scs-acme-server`, mit derselben Syntax und Semantik wie `allowed_networks`/`denied_networks` oben (Abschnitt 9.13) - standardmäßig gegen den direkten TCP-Peer geprüft (normalerweise der Reverse Proxy selbst, nicht der echte ACME-Client), sofern nicht zusätzlich `acme_access_control_use_forwarded_ip` gesetzt ist. Nur manuell bearbeitbar. |
| `acme_allowed_countries` / `acme_denied_countries` | Arrays von Strings | *(fehlt - keine Einschränkung)* | GeoIP-Zugriffskontrolle auf Länderebene für den eigenen Port von `scs-acme-server`, mit derselben Syntax/Semantik wie `allowed_countries`/`denied_countries` oben (Abschnitt 9.13), aufgelöst gegen dieselbe Adresse, die auch `acme_allowed_networks`/`acme_denied_networks` prüft (nativer Peer, oder die weitergeleitete Adresse, wenn `acme_access_control_use_forwarded_ip` gesetzt ist). Nur manuell bearbeitbar. |
| `acme_access_control_use_forwarded_ip` | boolean | `false` | Bei `true` werden `acme_allowed_networks`/`acme_denied_networks`/`acme_allowed_countries`/`acme_denied_countries` alle gegen die Adresse des echten Clients geprüft (über dieselbe Auflösung via vertrauenswürdigem `acme_trusted_proxy_ip`/`X-Forwarded-For`, die auch das IP-Pinning verwendet) statt gegen den direkten TCP-Peer - wirkt sich nur aus, wenn zusätzlich `acme_trusted_proxy_ip` gesetzt ist (Abschnitt 9.13). Nur manuell bearbeitbar. |
| `acme_access_control_default` | string | `"allow"` | Wie `access_control_default` oben, für die eigenen Felder `acme_allowed_networks`/`acme_denied_networks`/`acme_allowed_countries`/`acme_denied_countries` von `scs-acme-server` (Abschnitt 9.13). Unabhängig von der Einstellung des traditionellen Servers. Nur manuell bearbeitbar. |

**Hinweis:** Das Setzen von `data_dir` (über `--datadir`) verlegt die SQLite-Datenbank nach `<data_dir>/keysrv.db` - jedes serverseitige Tool (`scs-server`, `scs-crtmanager`, `scs-cltmanager`, `scs-crtrequest`, `scs-admintui`) liest `data_dir` beim Start aus `server_config.json` aus und folgt diesem Wert. Das Schlüsselpaar für die DB-Verschlüsselung (`/etc/sslcrtsrv/db_encryption_*.pem`) wird dadurch **nicht** verschoben; es liegt absichtlich unabhängig von `data_dir` immer unter `/etc/sslcrtsrv`.

### 5.2. Client-Konfiguration (client_config.json)

Wird von `scs-client init` (Abschnitt 4.3.2) geschrieben und nach einem erfolgreichen `register` an Ort und Stelle aktualisiert. Enthält den eigenen privaten Schlüssel des Clients - diese Datei sollte nur für den Eigentümer zugänglich sein (der strikte Standard aus Abschnitt 2.3.5 von `TECHNICAL_REFERENCE.de.md`, niemals der gruppenweit freigegebene Modus).

| Feld | Typ | Standardwert | Hinweise |
|---|---|---|---|
| `client_id` | string | der FQDN des Hosts | `--client-id`. |
| `server_host` | string | `localhost` | `--server-host` - muss fast immer explizit gesetzt werden. |
| `server_port` | integer | `5514` | `--server-port`. |
| `private_key` / `public_key` | PEM-Strings | *(generiert)* | Das Identitäts-Schlüsselpaar des Clients (Abschnitt 2.3.1 von `TECHNICAL_REFERENCE.de.md`). |
| `registration_secret` | string | *(wird interaktiv abgefragt, wenn `--registration-secret` weggelassen wird, damit es nicht in der Shell-History erscheint)* | Wird einmalig beim `register` verbraucht (Abschnitt 2.3.4 von `TECHNICAL_REFERENCE.de.md`). |
| `server_public_key` | PEM-String | *(fehlt bis nach einem erfolgreichen `register`)* | Wird automatisch hinzugefügt, sobald die Registrierung erfolgreich war; jede weitere Nachricht wird mit diesem Schlüssel verschlüsselt (Abschnitt 2.2.3 von `TECHNICAL_REFERENCE.de.md`). |
| `data_dir` | string | `/opt/sslcrtsrv` | `--datadir`. Wird geschrieben, derzeit aber von keinem Codepfad des Clients verwendet. |
| `notifiers` | object | *(fehlt, falls nichts konfiguriert)* | Gleiche Struktur wie das eigene `notifiers` von `server_config.json` (Abschnitt 10.2) - `name -> {"type", ...type fields}`, einschließlich `type: "email"` (mit den Feldnamen aus Abschnitt 10.1, hier ebenfalls unter einem Namen verschachtelt). **Kein Flag von `client.py init` schreibt dieses Feld** (anders als `server.py init --notifier`) - bearbeiten Sie die Datei direkt von Hand. |
| `notification_routing` | object | *(fehlt, falls nichts konfiguriert)* | Gleiche Struktur wie das eigene `notification_routing` von `server_config.json` (Abschnitt 10.3), jedoch mit client-spezifischen Event-Namen: `client_registered`, `client_certificate_requested`, `client_certificate_retrieved`, `client_update_downloaded`, `client_update_installed`, `client_key_rotated` sowie das generische `error` (Abschnitt 10.3.1). Ebenfalls direkt von Hand zu bearbeiten; kein CLI-Flag schreibt es. Wird bei jedem Unterbefehl außer `init` automatisch ausgewertet (Abschnitt 6.2/10.3.1) - ist weder dieses Feld noch `notifiers` konfiguriert, wird nichts gelesen oder gesendet, dasselbe No-op-Verhalten wie bei einer unkonfigurierten `server_config.json`. |
| `notification_rate_limit` / `notification_rate_limits` | object | Dieselben Standardwerte wie in `server_config.json` | Gleiche Struktur und Bedeutung wie die entsprechenden Felder von `server_config.json` (Abschnitt 10.7) - gilt für jede Benachrichtigung, die `client.py` sendet. Direkt von Hand zu bearbeiten; kein Flag von `client.py init` schreibt eines der beiden Felder. In der Praxis weitgehend theoretisch: Jeder Aufruf von `client.py` ist ein separater, kurzlebiger Prozess mit eigenen, leeren Rate-Limit-Zählern und sendet ohnehin höchstens eine Benachrichtigung pro Lauf (Abschnitt 10.3). |
| `update_package` | string | *(fehlt)* | Ein wörtlicher, fest eingetragener Paketname aus dem Katalog, den `update` verwendet, wenn `--update-package` nicht angegeben ist (Abschnitt 2.2.2 von `TECHNICAL_REFERENCE.de.md` / Abschnitt 9.9) - hat Vorrang vor `update_package_base` unten. Kein Flag von `client.py init` schreibt dieses Feld; bearbeiten Sie die Datei von Hand, analog zu `notifiers` oben. |
| `update_package_base` | string | *(fehlt)* | Wird mit dem automatisch erkannten Pakettyp dieser Installation (Abschnitt 2.2.2 von `TECHNICAL_REFERENCE.de.md`) zu `<base>-<type>` kombiniert, wenn weder `--update-package` noch `update_package` angegeben ist - z. B. `"sslcrtsrv-client"` + erkannter Typ `"deb"` -> `"sslcrtsrv-client-deb"`. Greift nur, wenn diese Installation tatsächlich einen erkennbaren Pakettyp hat (ein `.deb`-/Tarball-Build - ein Entwicklungs-Checkout per `pip install -e .` hat keinen). |
| `update_command` | string | *(fehlt)* | Voreinstellung für `--update-command` (Abschnitt 9.9) - der Shell-Befehl, den `update` nach dem Herunterladen eines neueren Pakets ausführt, und zwar nur, wenn tatsächlich eines heruntergeladen wurde. |
| `csr_defaults` | object | *(fehlt - `ec-256`, 12 Monate, keine Subject-Felder)* | CSR-Modus (Abschnitt 9.15): `{"key_type": ..., "key_lifetime_months": ..., "subject": {...}}`. `key_type` ist der Typ neu erzeugter Schlüssel: `ec-256`, `ec-384`, `rsa-2048`, `rsa-3072` oder `rsa-4096`. `key_lifetime_months` (1-36, Standard 12) gibt an, wie lange ein neuer Schlüssel verwendet wird, bevor der Client ihn ersetzt. `subject` enthält optionale Subject-Felder des CSR: `C`, `ST`, `L`, `O`, `OU`, `emailAddress`. Let's Encrypt ignoriert sie; kommerzielle CAs können sie verlangen. Manuell zu bearbeiten. |
| `csr_key_dir` | string | `keys` neben `client_config.json` | Ablageort der privaten Schlüssel im CSR-Modus: `<dir>/<Schlüsselname>/<Fingerprint>.key`, Verzeichnisse `0700`, Dateien `0600`. |
| `csr_keys` | object | *(geschrieben von `request --csr`/`rekey`)* | `name -> {"key_type", "current": <Fingerprint>, "created_at", "lifetime_months"}` - jeder lokale Schlüssel, seine aktuelle Version und seine Laufzeit. Wird von `scs-client` gepflegt; nicht bearbeiten. |
| `csr_certificates` | object | *(geschrieben von `request --csr`/`retrieve`)* | `fqdns -> {"key_name", "active_fp", "csr_fp"}` - welchen lokalen Schlüssel ein Zertifikat im CSR-Modus verwendet, zu welcher Schlüsselversion das installierte Zertifikat gehört und zu welcher der beim Server gespeicherte CSR. Wird von `scs-client` gepflegt; nicht bearbeiten. |

### 5.3. Konfiguration für Zertifikats-Requests (crtrequest_config.json)

Wird von keinem `init`-Befehl erzeugt - kopieren Sie `src/crtrequest_config.json.dist` nach `/etc/sslcrtsrv/crtrequest_config.json`, mit Eigentümer `sslcrtsrv-issuer` und Modus `0600` (`sudo chown sslcrtsrv-issuer: ... && sudo chmod 0600 ...`; das Paket setzt dies bei jedem Upgrade), und tragen Sie die echten Werte von Hand ein. Wird nur von `crtrequest.py` gelesen, das als `sslcrtsrv-issuer` läuft (Abschnitt 6.5); der Client und die Server-Prozesse greifen nie darauf zu.

| Feld | Typ | Hinweise |
|---|---|---|
| `DNS_PROVIDER_CONFIG.PDNS_Url` | string | Die URL der PowerDNS-API (Abschnitt 2.3.3). |
| `DNS_PROVIDER_CONFIG.PDNS_ServerId` | string | PowerDNS-Server-ID (typischerweise `localhost`). |
| `DNS_PROVIDER_CONFIG.PDNS_Token` | string | PowerDNS-API-Token - ein echtes Secret; daher wird diese Datei von Hand kopiert und ist nur für den Eigentümer zugänglich, statt an einem gruppenweit freigegebenen Ort generiert zu werden. |
| `CHALLENGE_ALIAS` | string | Das Delegationsziel, auf das der CNAME-Eintrag jeder Domain zeigt (Abschnitt 2.5.1 von `TECHNICAL_REFERENCE.de.md`) - hier **ohne** das Präfix `_acme-challenge.`; `crtrequest.py` fügt dieses Präfix bei der Berechnung des erwarteten CNAME-Ziels selbst hinzu. |
| `ACME_SH_PATH` | string | Bloßer Befehlsname (wird im `PATH` gesucht) oder absoluter Pfad zu `acme.sh`, falls es nicht bereits im `PATH` liegt. Standard ist der bloße Befehl `acme.sh`. Muss für `sslcrtsrv-issuer` erreichbar sein, darf also nicht in `/root` oder `/home` liegen (Abschnitt 4.5). |

### 5.4. Übersicht der Speicherorte der Konfigurationsdateien

| Pfad | Inhalt | Geschrieben von |
|---|---|---|
| `/etc/sslcrtsrv/server_config.json` | Server-Identität, Netzwerk, Einstellungen für ACME/Benachrichtigungen/Client-Pakete | `scs-server init`, `admintui` |
| `/etc/sslcrtsrv/client_config.json` | Client-Identität, Server-Adresse, Registration Secret | `scs-client init`/`register` |
| `/etc/sslcrtsrv/crtrequest_config.json` | Zugangsdaten des DNS-Providers, `CHALLENGE_ALIAS`, `acme.sh`-Pfad | Von Hand aus `src/crtrequest_config.json.dist` erstellt |
| `/etc/sslcrtsrv/db_encryption_private.pem` | Privater Schlüssel für die DB-Verschlüsselung (Abschnitt 2.3.3 von `TECHNICAL_REFERENCE.de.md`) - immer nur für den Eigentümer zugänglich | `crtmanager.py init-db-key` |
| `/etc/sslcrtsrv/db_encryption_public.pem` | Öffentlicher Schlüssel für die DB-Verschlüsselung - für alle lesbar (`0644`); nicht sensibel | `crtmanager.py init-db-key` |
| `<data_dir>/keysrv.db` | Die Datenbank, wenn das sqlite-Backend verwendet wird (Standard - Abschnitt 3.5 von `TECHNICAL_REFERENCE.de.md`) | `server.py`/beliebiges Tool, bei der ersten Verwendung |
| `<data_dir>/certs/cert-<id>/` | Das eigene `acme.sh`-Arbeitsverzeichnis eines Zertifikats | `crtrequest.py`, beim ersten Ausstellungsversuch |

Alle oben genannten Pfade sind Standardwerte, wobei `<data_dir>` standardmäßig `/opt/sslcrtsrv` ist; der Windows-Client verwendet `%ProgramData%\sslcrtsrv` statt `/etc/sslcrtsrv` (Abschnitt 4.8); `--config`/`--datadir`/`--certdir` (und für `crtrequest_config.json` ein an `crtrequest.py` selbst übergebenes `--config`) können sie alle verlegen, **mit Ausnahme** der Pfade des Schlüsselpaars für die DB-Verschlüsselung, die unabhängig von `--datadir` feste Konstanten unter `/etc/sslcrtsrv` sind (siehe Hinweis in Abschnitt 5.1).

---

## 6. Tool- und Skript-Referenz

Jedes Tool akzeptiert `-h`/`--help` (allgemein oder pro Subcommand) und `--version`. Wo ein Tool Subcommands hat, sind die Optionen nach Subcommand gruppiert; eine einzelne Option ohne Subcommand-Tabelle gilt für das Tool als Ganzes. Jeder der folgenden Befehle installiert außerdem eine Manpage (`man scs-client` usw.), die dieselben Subcommands und Flags im üblichen Unix-Referenzformat beschreibt.

### 6.1. server.py (scs-server)

```
scs-server [init | test-notifier] [options]
```

Mit dem Positionsargument `init` wird `server_config.json` erstellt oder aktualisiert; mit `test-notifier` wird eine echte Testnachricht über einen konfigurierten Notifier gesendet (Abschnitt 10.4); ganz ohne Argumente gestartet, nimmt der Server tatsächlich Verbindungen entgegen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.1/2.2).

| Option | Gilt für | Bedeutung |
|---|---|---|
| `--config PATH` | alle | Pfad zur Konfigurationsdatei. Standard: `/etc/sslcrtsrv/server_config.json`. |
| `--listen ADDR` | `init` | Listen-Adresse, die in die Konfiguration geschrieben wird. Standard: `0.0.0.0`. |
| `--port N` | `init` | Listen-Port, der in die Konfiguration geschrieben wird. Standard: `5514`. |
| `--bind-also HOST:PORT` | `init` | Mehrfach angebbar; fügt `bind_also` einen weiteren Eintrag hinzu (Abschnitt 5.1) - eine zusätzliche Adresse/einen zusätzlichen Port, auf dem der Server ebenfalls lauscht und der genauso behandelt wird wie der primäre. Verwenden Sie `[HOST]:PORT` für IPv6, z. B. `--bind-also [::1]:5514`. |
| `--datadir PATH` | `init` | Wird als `data_dir` gespeichert; verlegt die SQLite-Datenbank nach `<PATH>/keysrv.db` (Abschnitt 5.1). Standard: `/opt/sslcrtsrv`. |
| `--certdir PATH` | `init` | Wird als `cert_home_dir` gespeichert und zur Laufzeit tatsächlich verwendet (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3). Standard: `/opt/sslcrtsrv/certs`. |
| `--syslog-host` / `--syslog-port` / `--syslog-facility` | `init` | Protokolliert den laufenden Server-Prozess an einen entfernten Syslog-Server statt an den lokalen (Abschnitt 10.6). Standardwerte: kein Host (lokal `/dev/log`), Port `514`, Facility `daemon`. |
| `--registration-secret SECRET` | `init` | Setzt das gemeinsame Registration Secret explizit, statt eines zu generieren. |
| `--default-acme-provider NAME` | `init` | Standard: `letsencrypt`. |
| `--client-package NAME:PATH:VERSION[:DESCRIPTION]` | `init` | Mehrfach angebbar; legt einen Eintrag in `client_packages` an oder aktualisiert ihn (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.2.2). |
| `--notifier NAME:TYPE:key=value[,key=value...]` | `init` | Mehrfach angebbar; legt einen Eintrag in `notifiers` an oder aktualisiert ihn (Abschnitt 10.2) - einschließlich TYPE `email`, z. B. `--notifier admin-email:email:notification_recipient=admin@example.com,smtp_host=mail.example.com`. |
| `--notify-on EVENT:NAME[,NAME...]` | `init` | Mehrfach angebbar; legt das Routing eines Events in `notification_routing` an oder aktualisiert es (Abschnitt 10.3). |
| `--notification-rate-limit MAX` | `init` | Globale Obergrenze für Benachrichtigungen pro Zeitfenster für jeden Notifier ohne spezifischere Überschreibung (Abschnitt 10.7). Standard: `10`; `0` oder kleiner deaktiviert die Begrenzung vollständig. |
| `--notification-rate-limit-window SECONDS` | `init` | Länge des globalen Rate-Limit-Zeitfensters (Abschnitt 10.7). Standard: `300`. |
| `--notification-rate-limit-for NAME:MAX[:WINDOW]` | `init` | Mehrfach angebbar; legt eine benannte Überschreibung in `notification_rate_limits` an oder aktualisiert sie (Abschnitt 10.7) - `WINDOW` ist optional; ohne Angabe wird das globale Zeitfenster übernommen. |
| `--notifier-name NAME` | `test-notifier` | Über welchen konfigurierten Notifier (nach Name) die Testnachricht gesendet wird. |
| `--db-backend {sqlite,mysql,postgresql}` | `init` | Datenbank-Backend (`TECHNICAL_REFERENCE.de.md`, Abschnitt 3.5). Weglassen, um den Standard sqlite/`--datadir` beizubehalten - in diesem Fall ist kein weiteres `--db-*`-Flag nötig. |
| `--db-host` / `--db-port` / `--db-user` / `--db-password` / `--db-name` | `init` | Verbindungsdaten für `mysql`/`postgresql`, die in den passenden Unterabschnitt von `database` übernommen werden. `--db-port` ist ohne Angabe standardmäßig 3306 bzw. 5432. |

Wird `init` erneut gegen eine bestehende Konfigurationsdatei ausgeführt, fragt das Tool interaktiv, ob die Datei vollständig überschrieben (mit Generierung eines neuen Identitäts-Schlüsselpaars) oder nur um die angegebenen Optionen aktualisiert werden soll; im zweiten Fall bleiben das bestehende Schlüsselpaar, das Registration Secret und alle diesmal nicht angegebenen Optionen erhalten.

Derzeit bietet die CLI keinen Befehl zum Entfernen eines Client-Pakets, Notifiers oder Event-Routings - entfernen oder ändern Sie diese bei Bedarf in der Konfiguration oder verwenden Sie den Tab „Notifiers“ von `admintui` (Abschnitt 7.8).

### 6.2. client.py (scs-client)

```
scs-client <init|register|request|rekey|listcerts|info|retrieve|checkversion|listpackages|update> [options]
```

Jeder Subcommand außer `init` akzeptiert `--config PATH` (Standard: `/etc/sslcrtsrv/client_config.json`; unter Windows `%ProgramData%\sslcrtsrv\client_config.json`). Es gibt kein `--notify`-Flag: Jeder Subcommand außer `init` versucht nach Abschluss automatisch eine Admin-Benachrichtigung, allein abhängig davon, ob die Schlüssel `notifiers`/`notification_routing` in `client_config.json` für das jeweilige Ergebnis etwas routen (Abschnitt 10.3/10.3.1) - ist keiner der beiden Schlüssel konfiguriert, wird nichts gelesen oder gesendet.

| Subcommand | Positionsargumente | Optionen | Zweck | Benachrichtigungs-Event(s) |
|---|---|---|---|---|
| `init` | - | `--client-id`, `--server-host` (Standard `localhost`), `--server-port` (Standard `5514`), `--datadir`, `--registration-secret` (wird abgefragt, falls nicht angegeben), `--config` | Erstellt `client_config.json` und das Identitäts-Schlüsselpaar des Clients. | *(keine - nie eingebunden)* |
| `register` | - | `--config` | Registrierung beim Server (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.1). | `client_registered` bei Erfolg |
| `request` | `domains` (eine oder mehrere, durch Leerzeichen oder Komma getrennt) | `--csr`, `--key-name NAME`, `--key-type TYP`, `--key-lifetime MONATE`, `--config` | Meldet Interesse an einem neuen FQDNs-Set an (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2). Mit `--csr` (impliziert durch `--key-name`/`--key-type`/`--key-lifetime`) behält der Client den privaten Schlüssel und sendet stattdessen einen CSR (Abschnitt 9.15). `--key-name` wählt den lokalen Schlüssel (Standard `default`, von allen Zertifikaten gemeinsam genutzt), `--key-type` den Typ eines neu erzeugten Schlüssels, `--key-lifetime` die Laufzeit des Schlüssels (1-36 Monate). | `client_certificate_requested` bei Erfolg |
| `rekey` | - | `--key-name NAME` \| `--all`, `--key-type TYP`, `--key-lifetime MONATE`, `--at-renewal`, `--config` | CSR-Modus: erzeugt einen neuen Schlüssel für `NAME` (Standard `default`) oder für jeden lokalen Schlüssel, startet dessen Laufzeit neu und sendet für jedes Zertifikat, das ihn verwendet, einen neuen CSR. Der Server stellt sofort neu aus; mit `--at-renewal` bei der nächsten planmäßigen Erneuerung des jeweiligen Zertifikats (Abschnitt 9.15). | `client_key_rotated` bei Erfolg |
| `listcerts` | - | `--config` | Listet jedes FQDNs-Set auf, für das dieser Client aktuell autorisiert ist (`status=1`). | *(nur lesend - nur `error`)* |
| `info` | `fqdns` (eines oder mehrere) | `--config` | Ruft (nur lesend) Metadaten zu einem bereits autorisierten, bereits ausgestellten Zertifikat ab. | *(nur lesend - nur `error`)* |
| `retrieve` | `fqdns` (eines oder mehrere) | `--key`, `--cert`, `--intermediate`, `--combined`, `--all`, `--pfx PATH`, `--pfx-password-file FILE`, `--exec`, `--service-check HOST:PORT[/PROTO]`, `--service-timeout SEKUNDEN`, `--service-sni NAME`, `--config` | Ruft Zertifikatsdaten ab und speichert sie (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.4). Beendet sich speziell mit `10`, wenn eine vorhandene, noch gültige Datei unverändert gelassen statt überschrieben wurde - dies gilt nicht als Fehler und löst auch keine Erfolgs-Benachrichtigung aus (Abschnitt 10.3.1). Im CSR-Modus ersetzt er zuvor clientseitige Schlüssel, deren Laufzeit abgelaufen ist (Abschnitt 9.15). Mit `--service-check` wird das neue Zertifikat am laufenden Dienst geprüft und zurückgenommen, wenn er es nicht ausliefert - Exit `11`/`12` (Abschnitt 9.16). `--pfx` schreibt Schlüssel, Zertifikat und Intermediate als PKCS#12; `--exec` erhält den Fingerabdruck des Zertifikats in `$SSLCRTSRV_CERT_THUMBPRINT` (Abschnitt 4.8). | `client_certificate_retrieved` nur, wenn tatsächlich eine Datei geschrieben/ersetzt wurde |
| `checkversion` | - | `--config` | Vergleicht die Version dieses Clients mit der des Servers (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.2.3). Exit-Code `0`, wenn sie übereinstimmen oder dieser Client neuer ist, `1`, wenn der Server neuer ist. | *(nur lesend - nur `error`, einschließlich des Falls „server is newer“)* |
| `listpackages` | - | `--config` | Ruft den `/client-packages`-Katalog des Servers ab und gibt ihn aus (Name/Version/Beschreibung) - kein Download, nur eine Übersicht (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.2.2 / Abschnitt 9.9). | *(nur lesend - nur `error`)* |
| `update` | - | `--update-package NAME`, `--update-command CMD`, `--config` | Selbst-Update (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.2.2 / Abschnitt 9.9). Keines der beiden Flags ist mehr erforderlich - siehe die Auflösungsreihenfolge in `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.2.2. | `client_update_downloaded` (heruntergeladen, nicht installiert) oder `client_update_installed` (heruntergeladen und installiert); keines, wenn bereits aktuell |

Der Fehlerpfad jedes Subcommands (jeder Exit-Code außer `0` bzw. `10` bei `retrieve`) löst unabhängig von der obigen Tabelle das generische `error`-Event aus.

`listcerts` und `info` zeigen zusätzlich, wo der private Schlüssel eines Zertifikats liegt (`server` oder `client`).

Die Positionsargumente von `request`/`info`/`retrieve` akzeptieren entweder ein einzelnes kommagetrenntes Argument (`www.example.com,mail.example.com`) oder mehrere separate Argumente (`www.example.com mail.example.com`) - beides wird vor dem Senden zum selben kommagetrennten FQDNs-String zusammengefügt.

### 6.3. crtmanager.py (scs-crtmanager)

```
scs-crtmanager <command> [options]
```

Ohne Subcommand aufgerufen, gibt das Tool die Hilfe aus und beendet sich mit `1`.

| Subcommand | Positionsargumente | Optionen | Zweck |
|---|---|---|---|
| `list` | - | `--requested` (nur ausstehende/nicht ausgestellte), `--clients` (zeigt zusätzlich, welche Clients Zugriff haben) | Das Zertifikatsinventar (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4), einschließlich des Erneuerungszeitpunkts („Renew at“, Abschnitt 9.3). |
| `addlocal` | `key_file cert_file [intermediate_file]` | - | Fügt ein Zertifikat aus vorhandenen PEM-Dateien hinzu - ohne Beteiligung von `acme.sh` (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3). Die FQDNs werden aus dem Zertifikat selbst ausgelesen. |
| `update` | `key_file cert_file [intermediate_file]` | - | Ersetzt die Dateien eines vorhandenen Zertifikats an Ort und Stelle, wobei alle Verweise darauf (Client-Berechtigungen) erhalten bleiben. |
| `delete` | `identifier` (FQDNs oder Datenbank-Zeilen-ID) | - | Löscht ein Zertifikat und sein `acme.sh`-Arbeitsverzeichnis nach einer interaktiven Ja/Nein-Bestätigung (es gelten die Hinweise zur Bereinigung in `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.3.3). |
| `delete-invalid` | - | - | Listet alle abgelaufenen Zertifikate auf und löscht sie (nach Bestätigung) gesammelt. |
| `warn-stale-downloads` | - | `--days N` (Standard 21) | Bericht pro Client über aktive Zertifikatszuweisungen, deren zuletzt *heruntergeladene* Kopie innerhalb von `N` Tagen abläuft, bereits durch eine Erneuerung ersetzt wurde oder nie heruntergeladen wurde (Hinweis zum Download-Tracking in `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.4). |
| `set-provider` | `identifier provider` | - | Ändert den ACME-Provider eines Zertifikats oder setzt ihn auf `manual`, um das Zertifikat dauerhaft von der Automatisierung durch `crtrequest.py` auszunehmen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3). |
| `init-db-key` | - | `--overwrite` (gefährlich - macht jede bereits verschlüsselte Zeile unbrauchbar, sofern sie nicht vorher neu verschlüsselt wurde) | Einmalig: Erzeugt das Schlüsselpaar für die DB-Verschlüsselung (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.3.3). |
| `migrate-encrypt-keys` | - | `--dry-run` | Einmalig: Verschlüsselt alle älteren, noch im Klartext in der Datenbank gespeicherten privaten Schlüssel. |

### 6.4. cltmanager.py (scs-cltmanager)

```
scs-cltmanager <command> [options]
```

Ohne Subcommand aufgerufen, listet das Tool unbestätigte Client-Registrierungen auf (das ursprüngliche „getting started“-Beispiel aus der README). Eine Top-Level-Option `--config PATH` (Standard: `/etc/sslcrtsrv/server_config.json`, wie bei allen anderen Tools) ist nur relevant, wenn der verwaltete Server mit einem vom Standard abweichenden `--config` läuft - aus dieser Datei liest `confirm` die Daten, um für den Schritt der Identitätsprüfung den Fingerprint des Servers zu berechnen, und über sie wird die Datenbanksuche in das `data_dir` dieser Konfiguration verlegt, falls eines gesetzt ist.

| Subcommand | Positionsargumente | Zweck |
|---|---|---|
| `listall` | - | Kurzübersicht über alle Clients. |
| `list` | `[client_id]` | Alle Clients mit ihren Zertifikatsberechtigungen oder, falls angegeben, nur die eines einzelnen Clients. |
| `registration_command` | `[client_id] [--server-host HOST] [--server-port PORT]` | Gibt die Befehlszeilen für `scs-client init`/`register` aus, die auf einem neuen Client-Host auszuführen sind (Abschnitt 9.1), erzeugt aus `registration_secret`/`port` dieses Servers. `--server-host` ist erforderlich, sofern `listen_address` nicht bereits eine konkrete Adresse (keine Wildcard-Adresse) ist. |
| `confirm` | `client_id` | Bestätigt eine ausstehende Registrierung (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.1) - zeigt die Fingerprints beider öffentlicher Schlüssel an und fragt anschließend interaktiv Ja/Nein ab. |
| `acme_confirm` | `client_id` | Bestätigt einen ausstehenden ACME-Account (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.7.4 / Abschnitt 9.10) - eine Zeile mit `client_kind='acme'`, die über den `new-account`-Endpunkt von `scs-acme-server` registriert wurde statt über `scs-client register`. Fragt interaktiv Ja/Nein ab, nachdem nur der JWK-Thumbprint des Accounts nach RFC 7638 angezeigt wurde (anders als bei `confirm` oben gibt es keinen serverseitigen Fingerprint zum Vergleich). |
| `revoke` | `client_id` | Hebt die Bestätigung eines bereits bestätigten Clients vollständig auf (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.1) - **nicht** dasselbe wie `revoke_permission` unten. Funktioniert für einen ACME-Account identisch. |
| `delete` | `client_id` | Löscht einen Client-Eintrag nach Bestätigung vollständig. |
| `assign` | `client_id fqdns [--valid-until DATETIME]` | Gewährt einem Client Zugriff auf ein Zertifikat/FQDNs-Set (oder gibt ihn frei) (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2) - `status=1`, unabhängig davon, ob der Client es jemals selbst angefordert hat. `--valid-until` lässt die Berechtigung optional automatisch ablaufen; ohne Angabe läuft sie nie ab. |
| `revoke_permission` | `client_id fqdns` | Widerruft eine bestimmte Zertifikatsberechtigung oder, wenn `fqdns` den Wert `all` hat, alle Berechtigungen dieses Clients (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2). |
| `set_expiry` | `client_id fqdns <DATETIME\|never>` | Ändert das Ablaufdatum einer bereits erteilten Berechtigung, ohne ihren Status zu verändern (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2). |
| `clean_requests` | `[client_id]` | Löscht nach Bestätigung gesammelt ausstehende (`status=0`) Requests für einen oder alle Clients. |
| `set_allowed_ip` | `client_id {IP-OR-CIDR\|none}` | Setzt oder entfernt eine optionale IP-Bindung (Abschnitt 9.10) - wirkt nur bei ACME-Accounts; das traditionelle Protokoll berücksichtigt sie nie. Wird vor dem Speichern als echte IP-Adresse oder echtes CIDR-Netz validiert. |
| `acme_cancel_order` | `order_id` | Bricht eine hängende/tote ACME-Order ab (invalidiert sie) und gibt ihre Verarbeitungssperre frei, sodass für diese fqdns eine neue Order möglich ist, ohne auf den Ablauf der Order zu warten. |
| `acme_create_eab_grant` | `--label NAME --allowed-fqdns PATTERN [--expires DATETIME\|never]` | Erstellt vorab vereinbarte External-Account-Binding-Zugangsdaten nach RFC 8555 für einen vertrauenswürdigen ACME-Client (Abschnitt 9.11) - gibt die generierte Key-ID und den HMAC-Schlüssel genau einmal aus. |
| `acme_create_contact_token_grant` | `--label NAME --allowed-fqdns PATTERN [--expires DATETIME\|never] [--domain DOMAIN]` | Erstellt vorab vereinbarte Contact-Field-Token-Zugangsdaten für einen vertrauenswürdigen ACME-Client ganz ohne EAB-Unterstützung (Abschnitt 9.11) - gibt den exakten Contact-String mit Plus-Adressierung genau einmal aus. |
| `acme_list_trust_grants` | - | Listet alle ACME-Trust-Grants auf (niemals das Secret im Klartext, das sich aus den gespeicherten Daten nicht wiederherstellen lässt). |
| `acme_revoke_trust_grant` | `grant_id` | Widerruft einen Trust-Grant - er genehmigt ab sofort nichts Neues mehr automatisch, ohne die bereits gewährten Accounts/Berechtigungen anzutasten. |

### 6.5. crtrequest.py (scs-crtrequest)

```
scs-crtrequest [options]
```

Keine Subcommands - das Verhalten wird vollständig über Flags gesteuert. Das Tool wird typischerweise unbeaufsichtigt (über `sslcrtsrv-crtrequest.timer` oder per Cron) ohne `--cert-name` ausgeführt und verarbeitet dabei alle für einen traditionellen Client freigegebenen Zertifikate in einem Durchlauf (Freigaben eines ACME-Accounts werden übersprungen - dessen Zertifikate werden aus den CSRs ausgestellt, die sein eigener Client sendet).

**Läuft als `sslcrtsrv-issuer`.** Als root gestartet (eine Cron-Zeile, `admintui` über `sudo`), wechselt es vor allem anderen zu diesem Benutzer, sodass Zertifikatsverzeichnisse, `crtrequest.log` und das Datenbank-Journal nie mit root als Eigentümer angelegt werden. Ohne diesen Benutzer (z. B. bei einer Tarball-Installation) läuft es weiter als root und protokolliert eine Warnung.

**Immer nur ein Durchlauf.** Eine Sperre (`<data_dir>/crtrequest.lock`) verhindert überlappende Durchläufe. Ein Batch-Durchlauf (ohne `--cert-name`), der einen laufenden Durchlauf vorfindet, wird mit Exit-Code `0` übersprungen - der laufende Durchlauf erledigt die Arbeit bereits. Ein Lauf mit `--cert-name` oder `--force-dns-refresh`, z. B. „Issue now“ in `admintui`, wartet bis zu 10 Minuten und schlägt danach fehl mit `Another crtrequest.py pass is still running after 10 minutes - try again later.` `--check-dns-only` liest nur und wartet nie.

| Option | Bedeutung |
|---|---|
| `--config PATH` | Server-Konfigurationsdatei, aus der `cert_home_dir`/`default_acme_provider` gelesen werden. Standard: `/etc/sslcrtsrv/server_config.json`. |
| `--cert-name FQDNS` | Verarbeitet ein bestimmtes FQDNs-Set statt aller freigegebenen (z. B. „Issue now“ in `admintui`). |
| `--staging` | Fordert das Zertifikat aus der Staging-/Testumgebung der CA an (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.5). |
| `--force` | Erlaubt, dass ein Staging-Zertifikat ein vorhandenes gültiges Produktivzertifikat überschreibt. |
| `--debug-acme` | Fügt jedem Aufruf das `acme.sh`-eigene Flag `--debug` hinzu. |
| *(Standard, ohne Flag)* | Vor jedem Ausstellungs-/Erneuerungsversuch wird die DNS-Delegation geprüft; ein Zertifikat, dessen Delegation nicht eingerichtet ist, wird mit einer Warnung übersprungen, statt `acme.sh` daran scheitern zu lassen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.5.2). |
| `--no-check-dns` | Deaktiviert diese standardmäßige DNS-Prüfung vollständig und stellt das alte, bedingungslose Verhalten wieder her. |
| `--check-dns-only` | Reine Diagnose: prüft die DNS-Delegation und berichtet darüber, ruft jedoch nie `acme.sh` auf und verändert die Datenbank nicht (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.5.2). |
| `--force-dns-refresh` | Erzwingt eine echte Neuausstellung, um ein frisch rotiertes DNS-Provider-Token sofort in den gespeicherten Zustand von `acme.sh` zu übernehmen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.5). Verbraucht pro betroffener Domain eine echte Ausstellung - nicht für den Routinebetrieb gedacht. |
| `--notify` | Endet dieser Lauf mit einem oder mehreren Fehlern, wird zusätzlich eine Admin-Benachrichtigung über `notifiers`/`notification_routing` aus `server_config.json` gesendet (`error`-Event, Abschnitt 10.3) - eine einzige Nachricht, die alle während des Laufs protokollierten Fehler zusammenfasst. Standardmäßig deaktiviert; wird von den DNS-Prüf- und Issue-now-Aktionen von `admintui` nicht übergeben, da diese Fehler bereits live in ihrem Fortschrittsdialog anzeigen. Gedacht für unbeaufsichtigte Läufe (Cron), bei denen niemand stdout/`crtrequest.log` beobachtet. |
| `--verbose` / `-v` | Zeigt den vollständigen schrittweisen Fortschritt auf der Konsole an, nicht nur Fehler. Standardmäßig gibt die Konsole nur Fehlerzeilen aus - `crtrequest.log` (und Syslog, falls konfiguriert) erhalten unabhängig von diesem Flag immer alle Details. Die Live-Fortschrittsdialoge von `admintui` übergeben dieses Flag intern immer, sind also in keinem Fall betroffen. |
| `--summary` | Gibt am Ende eines normalen Ausstellungs-/Erneuerungslaufs eine Zeile aus - Gesamtzahl der betrachteten Zertifikate, wie viele erneuert/ausgestellt wurden, wie viele noch nicht zur Erneuerung fällig waren und bei wie vielen ein Fehler auftrat. Wird unabhängig von `--verbose` immer ausgegeben. Hat in Kombination mit `--check-dns-only` oder `--force-dns-refresh` keine Wirkung. |

### 6.6. admintui (scs-admintui)

```
scs-admintui
```

Akzeptiert außer `-h`/`--version` keine Argumente. Startet das in Abschnitt 7 ausführlich beschriebene Vollbild-Terminal-Dashboard - `q` beendet es, `F5` aktualisiert den aktiven Tab.

### 6.7. build-tarballs.py

```
python3 build-tarballs.py [--output-dir DIR]
```

Hilfsskript im Wurzelverzeichnis des Repositorys, nicht als Konsolenskript installiert (es ist ein Packaging-Tool, nicht Teil des Produkts selbst - Abschnitt 4.2). `--output-dir` ist standardmäßig `dist/`.

### 6.8. dbmigrate.py (scs-dbmigrate)

```
scs-dbmigrate <upgrade-schema | migrate> [options]
```

Schema-Upgrades der Datenbank und Datenmigration zwischen Backends (`TECHNICAL_REFERENCE.de.md`, Abschnitt 3.5) - bewusst das einzige Tool in diesem Projekt, das Schema-DDL ausführt oder Daten zwischen Backends kopiert; alle anderen Tools legen beim ersten Start immer nur ein frisches, aktuelles, leeres Schema an.

| Subcommand | Optionen | Zweck |
|---|---|---|
| `upgrade-schema` | `--config PATH` | Bringt das Schema des aktuell konfigurierten Backends an Ort und Stelle auf den neuesten Stand (z. B. durch Hinzufügen von `certificates.id` bei einer bereits bestehenden Installation). Kann gefahrlos wiederholt ausgeführt werden - ist das Schema bereits aktuell, passiert nichts, ebenso bei einer brandneuen Datenbank (dort gibt es noch nichts zu aktualisieren). Führen Sie es einmal aus, nachdem Sie `sslcrtsrv` auf eine Version aktualisiert haben, die das Schema geändert hat, und bevor Sie ein anderes Tool starten. |
| `migrate` | `--to-backend {sqlite,mysql,postgresql}` (erforderlich), `--host`, `--port`, `--user`, `--password`, `--database`, `--config PATH` | Kopiert alle Client-, Zertifikats- und Berechtigungszeilen in ein frisch angelegtes Ziel-Backend und richtet `server_config.json` anschließend darauf aus. Fragt interaktiv nach allen Verbindungsdaten, die nicht als Flag angegeben wurden. Lässt das Quell-Backend und seine Daten unverändert. Eine Zeile in `client_certificate_relations`, die auf einen in der Quelle nicht mehr vorhandenen Client bzw. ein nicht mehr vorhandenes Zertifikat verweist (SQLite erzwingt diesen Fremdschlüssel nie, daher können sich solche Zeilen unbemerkt ansammeln - `fixed-issues.md`), wird übersprungen und ausgegeben, aber nicht als fatal behandelt. Ein fehlender Treiber (`PyMySQL`/`psycopg2`) oder ein nicht erreichbares Ziel führt zu einer verständlichen Fehlermeldung mit konkretem Lösungshinweis statt eines rohen Tracebacks. |

### 6.9. acme_server.py (scs-acme-server)

```
scs-acme-server [--config PATH]
```

Der Protokollserver nach RFC 8555 (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.7). Keine Subcommands - er erledigt genau eine Aufgabe: Er liest die `acme_*`-Einstellungen aus `server_config.json` (Standard: `/etc/sslcrtsrv/server_config.json`, dieselbe `--config`-Konvention wie bei allen anderen Tools) und nimmt Verbindungen entgegen. Er verweigert den Start mit einer klaren Fehlermeldung mit konkretem Lösungshinweis, wenn `acme_enabled` nicht `true` ist oder wenn `acme_enabled` zwar `true` ist, aber `acme_external_url` fehlt (Abschnitt 4.6). Schon für den Import wird die Abhängigkeit `josepy` aus dem Extra `acme` benötigt - ist sie nicht installiert, nennt eine klare, auf `ImportError` basierende Meldung das fehlende Paket, statt eines undurchsichtigen Tracebacks.

Wie `server.py` überwacht er `server_config.json` auf Änderungen und startet sich per Re-Exec an Ort und Stelle neu, um sie zu übernehmen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.6) - völlig unabhängig davon, ob der traditionelle `server.py`-Prozess überhaupt läuft, da es sich um zwei voneinander unabhängige Prozesse handelt, die lediglich dieselbe Konfigurationsdatei und dieselbe Datenbank nutzen.

Keine eigenen Subcommands `init`/`test-notifier` - die Verwaltung von Accounts und Orders ist Aufgabe von `cltmanager.py` (Abschnitt 6.4/9.10), und Admin-Benachrichtigungen für ACME-Events verwenden dieselbe `notifiers`/`notification_routing`-Konfiguration, die der traditionelle Server bereits hat (Abschnitt 10).

---

## 7. Leitfaden zum admintui-Dashboard

`scs-admintui` hat keine eigene Anmelde- oder Zugriffskontrollschicht und keinen Netzwerk-Listener - es ist eine lokale Terminalanwendung, deren Sicherheit vollständig an die Zugriffskontrolle auf Betriebssystemebene delegiert ist (wer eine Shell als der richtige Unix-Benutzer erhält, typischerweise über die lokale Konsole oder SSH, hat vollen Zugriff auf alle angebotenen Aktionen: Widerrufen, Löschen, Bestätigen usw.). Dies ist eine bewusste Designentscheidung für die vorgesehene reine Lokal-/SSH-Nutzung und kein Versehen (`docs/internal/security/SECURITY_FINDINGS.md`, Finding #25) - beschränken Sie entsprechend, wer sich auf diesem Host als dieser Benutzer anmelden kann.

### 7.1. Navigation, Layout und Keybindings

`scs-admintui` öffnet ein Vollbild-Dashboard: eine Kopfzeile, eine Reihe von Tabs, den Inhalt des aktiven Tabs und eine Fußzeile mit den Keybindings dieses Tabs. Klicken Sie auf einen Tab, um zu ihm zu wechseln, oder bewegen Sie den Fokus auf die Tab-Leiste und verwenden Sie `Left`/`Right`. Innerhalb eines Tabs bewegen `Tab`/`Shift+Tab` wie gewohnt den Fokus zwischen den Widgets (Filter-Buttons, Datentabelle usw.).

Zwei Keybindings gelten überall:

| Taste | Aktion |
|---|---|
| `q` | Beenden |
| `F5` | Daten des aktuell aktiven Tabs aktualisieren |

Jeder Tab aktualisiert seine Daten außerdem automatisch, sobald er zum aktiven Tab wird (ein Wechsel zu „Clients“ nach einer Freigabe in „Onboarding“ zeigt also immer den aktuellen Stand) - `F5` ist nur nötig, um einen Tab zu aktualisieren, den Sie bereits ansehen. Alle listenartigen Tabs folgen derselben zeilenbasierten Konvention: Wählen Sie eine Zeile mit dem Cursor aus (oder per Doppelklick, wo angegeben) und verwenden Sie die Keybindings des jeweiligen Tabs, die in seiner Fußzeile angezeigt werden.

### 7.2. Tab „Onboarding“

Der beim Start voreingestellte Tab und der einzige Ort, der Client-Bestätigung und Zertifikatsfreigabe in einem einzigen Workflow vereint. Er listet jeden Client auf, der Aufmerksamkeit erfordert: noch nicht bestätigt und/oder mit mindestens einem ausstehenden (`status=0`) Zertifikats-Request (`TECHNICAL_REFERENCE.de.md`, Abschnitte 2.4.1/2.4.2) - ein Client, auf den beides nicht zutrifft, erscheint hier gar nicht.

Die Auswahl einer Zeile (`Enter` oder Doppelklick) öffnet einen kombinierten Detaildialog:

- Ist der Client noch nicht bestätigt, zeigt der Dialog die Fingerprints der öffentlichen Schlüssel von Client und Server an (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.3.4) und verlangt das Anhaken von „I have compared this fingerprint out-of-band and it matches“, bevor „Approve selected“ überhaupt aktiviert wird.
- Eine Checkliste der ausstehenden FQDNs-Sets des Clients, standardmäßig alle ausgewählt - heben Sie die Auswahl derjenigen auf, die nicht gewährt werden sollen.
- **Approve selected**: bestätigt den Client (falls noch nicht geschehen) und gewährt (`status=1`) in einer einzigen Aktion jedes markierte FQDNs-Set.
- **Reject selected**: verwirft stattdessen die markierten ausstehenden Requests (löscht diese Relationen vollständig - sie müssten erneut angefordert werden, um wieder zu erscheinen).
- **Delete client**: entfernt den Client nach einer Sicherheitsabfrage vollständig.

Dieser Tab ist eine reine UI-Erleichterung - alles, was er tut, ist eine direkte Kombination derselben Grundfunktionen, die auch `cltmanager.py confirm`/`assign`/`revoke_permission` verwenden (Abschnitt 6.4), nur als eine kombinierte Aktion statt mehrerer einzelner Befehle dargestellt.

### 7.3. Tab „Certificates“

Jedes Zertifikat, das tatsächlich in der Datenbank existiert (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4), mit einer Filterleiste (All / Expiring soon / Expired) und einer ein- und ausblendbaren Spalte „Clients“, die zeigt, welche Clients auf das jeweilige Zertifikat Zugriff haben. „Renew at“ zeigt, wann `crtrequest.py` das Zertifikat erneuert (Abschnitt 9.3). Ein Klick auf den Spaltenkopf „FQDN“, „Last update“ oder „Provider“ sortiert nach dieser Spalte (aufsteigend); ein erneuter Klick auf denselben Spaltenkopf kehrt die Reihenfolge um. Bei einem Multi-Domain-/SAN-Zertifikat sortiert „FQDN“ nach der vollständigen, durch Leerzeichen getrennten Namensliste als einem einzigen String, nicht nach einzelnen Namen.

Ein Suchfeld links neben den Filter-Buttons (mit `Ctrl+F` per Tastatur direkt erreichbar) schränkt die Tabelle schon während der Eingabe ein und filtert „FQDN“ per einfacher Teilstring-Suche - ohne Beachtung der Groß-/Kleinschreibung, ohne Wildcards oder reguläre Ausdrücke. Es lässt sich mit der Filterleiste und einer aktiven Sortierung kombinieren.

| Taste | Aktion |
|---|---|
| `a` | Fügt ein Zertifikat aus lokalen Schlüssel-/Zertifikats-(/Intermediate-)Dateien hinzu - `crtmanager.py addlocal` (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3) |
| `u` | Aktualisiert die Dateien eines vorhandenen Zertifikats an Ort und Stelle |
| `p` | Ändert den ACME-Provider eines Zertifikats oder markiert es als `manual` |
| `i` | Stellt das Zertifikat sofort über `acme.sh` aus bzw. erneuert es (mit Live-Ausgabe; `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3) |
| `D` | Löscht das ausgewählte Zertifikat (und sein `acme.sh`-Arbeitsverzeichnis) nach Bestätigung |
| `d` | Prüft die DNS-Delegation für das ausgewählte Zertifikat (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.5.2) |
| `c` | Blendet die Spalte „Clients“ ein/aus |

Ein Doppelklick auf eine Zeile öffnet eine schreibgeschützte Liste aller Clients mit Zugriff auf dieses Zertifikat, einschließlich des Datums „Permission Expires“ der jeweiligen Berechtigung (`client_certificate_relations.permission_valid_until`, `TECHNICAL_REFERENCE.de.md`, Abschnitt 3.3) neben ihrem Status - unabhängig vom und im Allgemeinen abweichend vom Ablaufdatum des Zertifikats selbst, das in der Haupttabelle angezeigt wird.

### 7.4. Tab „Requests“

Noch nicht ausgestellte Zertifikats-Requests (`crtmanager.py list --requested` - `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2), unabhängig davon, ob sie bereits freigegeben sind (`status=1`, z. B. freigegeben, aber noch nicht von `crtrequest.py` verarbeitet) oder noch ausstehen (`status=0`).

| Taste | Aktion |
|---|---|
| `i` | Stellt das ausgewählte FQDNs-Set sofort über `acme.sh` aus (derselbe Live-Ausgabe-Dialog wie im Tab „Certificates“) |
| `d` | Prüft die DNS-Delegation für das ausgewählte FQDNs-Set |

### 7.5. Tab „Clients“

Jeder Client, mit einer Filterleiste (All / Pending / Confirmed) und Zertifikatszählern pro Client (valid / invalid-or-unissued / requested) - ein Zertifikat, dessen eigene Berechtigung ihr Ablaufdatum überschritten hat (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.2), zählt hier ebenfalls als ungültig, auch wenn das Zertifikat selbst noch einwandfrei gültig ist. Die Spalte „Last IP“ zeigt die Quelladresse der letzten erfolgreichen Verbindung bzw. des letzten erfolgreichen Requests dieses Clients (Abschnitt 3.1 in `TECHNICAL_REFERENCE.de.md`) - bei einem ACME-Account hinter dem obligatorischen Reverse Proxy ist das die aufgelöste Adresse des echten Clients, nicht die des Proxys, dieselbe Auflösung, die auch `acme_access_control_use_forwarded_ip` verwendet (Abschnitt 9.13). Bei einem ACME-Client zeigt „Last connection“ stattdessen den Zeitpunkt seiner letzten Order - ein ACME-Account authentifiziert sich per JWS, nicht über den Pfad der signierten Nachrichten des traditionellen Protokolls, und hat daher nie einen eigenen direkten Eintrag für die letzte erfolgreiche Verbindung.

Ein Klick auf den Spaltenkopf „Client ID“, „Type“, „Version“ oder „Last connection“ sortiert nach dieser Spalte (aufsteigend); ein erneuter Klick auf denselben Spaltenkopf kehrt die Reihenfolge um. „Version“ wird numerisch sortiert (z. B. `0.9.10` nach `0.9.8`), nicht als reiner Text.

Ein Suchfeld links neben den Filter-Buttons (mit `Ctrl+F` per Tastatur direkt erreichbar) schränkt die Tabelle schon während der Eingabe ein und filtert „Client ID“ per einfacher Teilstring-Suche - ohne Beachtung der Groß-/Kleinschreibung, ohne Wildcards oder reguläre Ausdrücke. Es lässt sich mit der Filterleiste und einer aktiven Sortierung kombinieren.

Jede Zeile ist farblich markiert, um Clients hervorzuheben, die Aufmerksamkeit benötigen: **rot** für einen Client, der noch nicht bestätigt ist oder noch nie als aktiv gesehen wurde; **gelb** für einen bestätigten Client, der in den letzten zwei Monaten nicht als aktiv gesehen wurde (ein ungefährer Schwellenwert, nicht kalendergenau). „Als aktiv gesehen“ bedeutet je nach Client-Art etwas anderes, da sich beide völlig unterschiedlich authentifizieren: bei einem traditionellen Client (`client_kind='custom'`) die letzte erfolgreiche Prüfung einer signierten Nachricht, bei einem ACME-Account dessen letzte Order (mit beliebigem Status, auch eine fehlgeschlagene/abgelaufene - immerhin ein Beleg dafür, dass der Account etwas getan hat) - das eigene Feld für die letzte Verbindung wird bei einem ACME-Account nie befüllt, da er sich per JWS statt über die signierten Nachrichten des traditionellen Protokolls authentifiziert.

| Taste | Aktion |
|---|---|
| `c` | Bestätigt den ausgewählten Client |
| `R` (Shift+R) | Hebt die Bestätigung des ausgewählten Clients auf (Widerruf) - `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.1; nicht zu verwechseln mit dem Widerruf einer Zertifikatsberechtigung |
| `d` | Löscht den ausgewählten Client nach Bestätigung |
| `Enter` | Öffnet die Berechtigungsdetails des Clients (auch per Doppelklick auf eine Zeile erreichbar) |

Der Dialog mit den Berechtigungsdetails zeigt den Fingerprint des Clients (jederzeit erneut prüfbar, nicht nur beim Onboarding) und jede Zertifikatsberechtigung, die der Client besitzt - einschließlich ihres eigenen, vom Zertifikat getrennten Ablaufdatums - sowie Buttons, um eine neue Domain zuzuweisen (optional mit eigenem Ablaufdatum), das Ablaufdatum einer ausgewählten Berechtigung zu setzen oder zu ändern, eine ausgewählte Berechtigung zu widerrufen oder alle auf einmal zu widerrufen (`cltmanager.py assign`/`set_expiry`/`revoke_permission` - Abschnitt 6.4). Eine abgelaufene Berechtigung wird mit „(expired)“ markiert und genauso hervorgehoben wie ein abgelaufenes Zertifikat.

### 7.6. Tab „Config“

Ein Formulareditor für jedes Feld von `server_config.json` (Abschnitt 5.1) mit Ausnahme des Identitäts-Schlüsselpaars des Servers - dessen Neuerzeugung ist ein weitaus größerer, störender Vorgang (jedem bereits registrierten Client müsste der neue öffentliche Schlüssel erneut verteilt werden), als ein routinemäßiges Einstellungsformular auslösen sollte, daher ist es hier bewusst ausgelassen - und mit Ausnahme der Admin-Benachrichtigungen, die stattdessen vollständig im Tab „Notifiers“ (Abschnitt 7.8) liegen. Enthält einen Button „Generate new“ für das Registration Secret sowie die Aktionen „Reload from disk“/„Save“.

Der Selektor „Database backend“ im Abschnitt „Storage“ (sqlite/mysql/postgresql, `TECHNICAL_REFERENCE.de.md`, Abschnitt 3.5) zeigt die passenden Felder für die Verbindungsdaten des jeweils ausgewählten Backends; beim Speichern werden die Werte mit dem bereits auf der Festplatte vorhandenen Stand zusammengeführt, sodass ein Wechsel des Backends hin und zurück die gespeicherten Verbindungsdaten des anderen Backends nie verwirft. Eine Änderung des Backends an dieser Stelle bearbeitet nur die Konfiguration - sie führt selbst weder ein Schema-Upgrade noch eine Datenmigration durch (dafür ist `scs-dbmigrate` aus Abschnitt 6.8 zuständig).

Ein Abschnitt „ACME server“ deckt die vier Kerneinstellungen von `scs-acme-server` ab (Abschnitt 4.6/5.1): eine Checkbox „Enabled“, „External URL“, „Listen address“ und „Port“. Das Speichern mit aktivierter Checkbox, aber leerem Feld „External URL“ wird mit einer Inline-Fehlermeldung abgelehnt, entsprechend der Startprüfung von `scs-acme-server` selbst. „Listen address“/„Port“ können leer gelassen werden, um auf die Standardwerte von `scs-acme-server` (`127.0.0.1`/`5580`) zurückzufallen, statt einen expliziten Wert zu schreiben. Für die fünf feineren Tuning-Einstellungen (`acme_nonce_ttl_seconds` und verwandte, siehe Tabelle in Abschnitt 5.1) gibt es hier keine Formularfelder - bearbeiten Sie dafür `server_config.json` von Hand.

Wie bei jeder anderen Art, `server_config.json` zu bearbeiten, greift nach dem Aktualisieren/Überschreiben der Konfigurationsdatei die Live-Reload-Funktion des Servers, d. h. alle Änderungen werden automatisch und sofort aktiv, ohne dass ein manueller Neustart nötig ist.

### 7.7. Tab „Maintenance“

Einmalige oder seltene administrative Vorgänge, bewusst von den täglich genutzten Tabs ferngehalten:

- **DB encryption key**: erzeugt das Schlüsselpaar (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.3.3) oder überschreibt ein vorhandenes (erfordert zur Bestätigung die Eingabe von `OVERWRITE` - dadurch wird jeder bereits verschlüsselte private Zertifikatsschlüssel dauerhaft unbrauchbar, sofern er nicht vorher mit dem neuen Schlüssel neu verschlüsselt wurde).
- **Legacy plaintext key migration**: Vorschau oder tatsächliche Ausführung von `crtmanager.py migrate-encrypt-keys`.
- **Bulk cleanup**: löscht alle abgelaufenen Zertifikate oder bereinigt alle veralteten ausstehenden (`status=0`) Requests über alle Clients hinweg.
- **DNS delegation**: „Check DNS (all tracked certificates)“ - die Massenvariante von `--check-dns-only` aus `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.5.2.

### 7.8. Tab „Notifiers“

Jeder konfigurierte Admin-Notifier (Abschnitt 10.2), unabhängig vom Typ - der universelle Ersatz für den alten E-Mail-Abschnitt mit festem Namen im Tab „Config“. Eine Tabelle listet für jeden Notifier den Namen, den Typ, die Events, an die er geroutet wird (Abschnitt 10.3), und gegebenenfalls seine Rate-Limit-Überschreibung (Abschnitt 10.7, andernfalls „default“) auf.

| Taste | Aktion |
|---|---|
| `a` | Fügt einen neuen Notifier hinzu |
| `u` / `Enter` / Doppelklick | Bearbeitet den ausgewählten Notifier |
| `D` | Löscht den ausgewählten Notifier nach Bestätigung |

Das Formular zum Hinzufügen/Bearbeiten hat ein Feld „Name“ (nach dem Anlegen unveränderlich - Umbenennen wird hier nicht unterstützt; löschen Sie den Notifier stattdessen und legen Sie ihn unter einem neuen Namen wieder an) und ein Dropdown „Type“, das umschaltet, welche weiteren Felder angezeigt werden, passend zu den tatsächlichen Anforderungen dieses Typs (dieselben Felder wie in der Tabelle in Abschnitt 10.2, z. B. `notification_recipient`/`smtp_host`/... für `email`, `api_token`/`user_key` für `pushover`). Darunter steuert je eine Checkbox pro Event (`registration`/`certificate_request`/`error`) das Routing, und zwei optionale Felder ermöglichen es, das Rate Limit für Benachrichtigungen nur für diesen Notifier zu überschreiben - lassen Sie beide leer, um den globalen Standard zu übernehmen (Abschnitt 10.7).

Ein Button „Test“ sendet eine echte Testnachricht mit den aktuell im Formular eingegebenen Werten - die noch nicht unbedingt gespeichert sind - über dieselbe Funktion `send_test_notification_for()`, die auch der CLI-Befehl `test-notifier` verwendet (Abschnitt 10.4), sodass er für jeden Notifier-Typ identisch funktioniert, nicht nur für E-Mail. Der Test läuft in einem Worker-Thread im Hintergrund, damit der Netzwerkaufruf (SMTP oder ein HTTP-Request) das Dashboard nie einfriert.

Wie beim Tab „Config“ werden Änderungen hier erst beim nächsten Neustart des Server-Prozesses wirksam (bzw., da `server_config.json` in beiden Fällen denselben Live-Reload-Mechanismus nutzt, automatisch und sofort über `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.6).

---

## 8. Referenz zur Datenspeicherung

### 8.1. Verzeichnisstruktur

#### 8.1.1. /etc/sslcrtsrv

Konfiguration und Schlüssel (Abschnitt 5.4). Auf einem Server gehört das Verzeichnis selbst `sslcrtsrv:sslcrtsrv` und hat den Modus `2750`: setgid, sodass Dateien, die `root` dort anlegt (`sudo scs-server init`), die Gruppe `sslcrtsrv` erben (Abschnitt 2.3.5 in `TECHNICAL_REFERENCE.de.md`).

| Datei | Inhalt | Eigentümer, Modus |
|---|---|---|
| `server_config.json` | Server-Identität, Netzwerk- und Feature-Einstellungen (Abschnitt 5.1) | Gruppe `sslcrtsrv`, `0660` |
| `client_config.json` | Client-Identität und Server-Adresse (Abschnitt 5.2) - nur auf Client-Hosts vorhanden | nur Eigentümer, `0600` |
| `crtrequest_config.json` | Zugangsdaten für den DNS-Provider und `CHALLENGE_ALIAS` (Abschnitt 5.3) - nur dort vorhanden, wo `crtrequest.py` läuft | `sslcrtsrv-issuer`, `0600` |
| `db_encryption_private.pem` | Privater Schlüssel für die DB-Verschlüsselung (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.3.3) - nur die Server-Prozesse entschlüsseln | `sslcrtsrv`, `0600` |
| `db_encryption_public.pem` | Öffentlicher Schlüssel für die DB-Verschlüsselung - nicht vertraulich | `sslcrtsrv`, `0644` |

#### 8.1.2. /opt/sslcrtsrv

Laufzeitdaten. Das Verzeichnis gehört `sslcrtsrv:sslcrtsrv` und hat den Modus `2770` - für die Gruppe beschreibbar, weil `sslcrtsrv-issuer` (Mitglied der Gruppe `sslcrtsrv`) hier das Datenbank-Journal und die Sperrdatei schreibt.

| Pfad | Inhalt | Eigentümer, Modus |
|---|---|---|
| `keysrv.db` | Die Datenbank, sofern das sqlite-Backend verwendet wird (Standard - `TECHNICAL_REFERENCE.de.md`, Abschnitt 3.5) | Gruppe `sslcrtsrv`, `0660` |
| `logs/` | Die Logdateien aller Tools (Abschnitt 10.6); `crtrequest.log` gehört `sslcrtsrv-issuer` | `sslcrtsrv:sslcrtsrv`, `2770` |
| `certs/` | Basisverzeichnis für die Arbeitsverzeichnisse der einzelnen Zertifikate (`cert_home_dir`, Abschnitt 5.1) - nur `crtrequest.py` verwendet es | `sslcrtsrv-issuer`, `0700` |
| `cltpkg/` | Basisverzeichnis für alle Dateien, die der Server-Prozess per HTTP-Request bereitstellen soll | lesbar für `sslcrtsrv` |
| `crtrequest.lock` | Die Sperre von `crtrequest.py` (Abschnitt 6.5) | Gruppe `sslcrtsrv`, `0660` |
| `crtrequest.trigger` | Wird nach einem ACME-`finalize` neu geschrieben, um einen Durchlauf zu starten (Abschnitte 4.4/9.10) | `sslcrtsrv`, `0660` |

#### 8.1.3. acme.sh-Arbeitsverzeichnisse pro Zertifikat

Jedes Zertifikat erhält ein eigenes Verzeichnis, `cert_home_dir/cert-<id>` (wobei `<id>` die `certificates.id` des Zertifikats ist, `TECHNICAL_REFERENCE.de.md`, Abschnitt 3.2 - was mit diesem Verzeichnis geschieht, wenn ein Zertifikat gelöscht wird, beschreiben `TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3/`fixed-issues.md`), das `acme.sh` als `--home` übergeben wird. Fast alles darin ist interner Zustand von `acme.sh` (seine Account-Konfiguration, CA-Metadaten und seine eigenen Arbeitsdateien pro Domain) - nichts, was dieses Projekt liest, schreibt oder verstehen muss. Die drei Dateien, die dieses Projekt *tatsächlich* zurückliest, weil `acme.sh` ausdrücklich angewiesen wurde, sie dort zu schreiben (`--cert-file`/`--key-file`/`--ca-file`), sind:

| Datei | Inhalt |
|---|---|
| `ssl.cer` | Das ausgestellte Zertifikat |
| `ssl.key` | Sein privater Schlüssel |
| `intermed.cer` | Das Intermediate-Zertifikat der CA |

`crtrequest.py` liest außerdem die Domain-Konfiguration von `acme.sh` (`<domain>[_ecc]/<domain>.conf`) für den Erneuerungszeitpunkt (`Le_NextRenewTime`) und die Directory-URL der CA (`Le_API`), Abschnitt 9.3.

Diese drei Dateien werden unmittelbar nach einer erfolgreichen Ausstellung in die Datenbank eingelesen (`TECHNICAL_REFERENCE.de.md`, Abschnitt 2.4.3); danach liest sie nichts mehr von der Festplatte. `acme.sh` selbst liest und überschreibt sie bei der nächsten Erneuerung im Rahmen seines normalen Betriebs mit demselben `--home`. Das manuelle Hinzufügen, Bearbeiten oder Entfernen von Inhalten in einem `cert-<id>`-Verzeichnis wird nicht unterstützt - lassen Sie diese Verzeichnisse vollständig unangetastet und überlassen Sie ihre Verwaltung `crtrequest.py`/`acme.sh`.

Zertifikate, die aus einem CSR ausgestellt werden, erhalten ein eigenes Home neben `cert-<id>`, weil acme.sh statt eines übergebenen CSR einen gespeicherten Domain-Schlüssel signiert, sobald das Home einen solchen enthält:

| Verzeichnis | Verwendet für |
|---|---|
| `cert-<id>-acme-a<Account-ID>` | ACME-Server-Orders dieses Accounts (Abschnitt 9.10) |
| `cert-<id>-c<Client-DB-ID>` | Zertifikate dieses Clients im CSR-Modus (Abschnitt 9.15) |

Sie enthalten keinen privaten Schlüssel des Zertifikats. `crtrequest.py` entfernt ein solches Verzeichnis, sobald sein Client bzw. Account keine CSR-Relation zu diesem Zertifikat mehr hat; `scs-crtmanager delete` entfernt sie zusammen mit `cert-<id>`.

### 8.2. Datenbankschema

Die vollständige Schema-Referenz Tabelle für Tabelle (`clients`, `certificates`, `client_certificate_relations`, `used_nonces`, die Details zu den austauschbaren Backends und die ACME-Tabellen) wurde nach `TECHNICAL_REFERENCE.de.md`, Abschnitt 3 verschoben. Der CSR-Modus (Abschnitt 9.15) speichert CSR und ausgestelltes Zertifikat pro Client in `client_certificate_relations`; vor 1.0.2 angelegte Datenbanken benötigen `scs-dbmigrate upgrade-schema` (Abschnitt 6.8).

---

## 9. Administrations-Workflows

Jeder dieser Abläufe fasst Inhalte zusammen, die an anderer Stelle bereits ausführlich behandelt werden - dieser Abschnitt ist aufgabenorientiert zu lesen („Ich muss X erledigen“) und enthält keine neuen Informationen.

### 9.1. Onboarding eines neuen Clients

Der Tab „Onboarding“ von `admintui` (Abschnitt 7.2) erledigt dies in einem kombinierten Schritt; das manuelle Äquivalent:

1. Auf dem Client-Host: `scs-client init --server-host <server>`, anschließend `scs-client register`.
2. Vergleichen Sie die ausgegebenen Fingerprints der öffentlichen Schlüssel out-of-band mit dem Administrator des Clients (Abschnitt 2.3.4 in `TECHNICAL_REFERENCE.de.md`).
3. Auf dem Server: `sudo scs-cltmanager confirm <client-id>`.

`sudo scs-cltmanager registration_command` (Abschnitt 6.4), zuerst auf dem Server ausgeführt, gibt die exakten `init`/`register`-Befehlszeilen aus Schritt 1 aus (mit Adresse/Port/Registrierungsgeheimnis dieses Servers bereits eingesetzt) sowie einen Hinweis auf Schritt 3 - fügen Sie diese Ausgabe auf dem neuen Client-Host ein, statt die obige Abfolge von Hand einzutippen.

### 9.2. Zertifikate anfordern und freigeben

1. Der Client stellt einen Request: `scs-client request <fqdns>` (Abschnitt 2.4.2 in `TECHNICAL_REFERENCE.de.md`) - alternativ kann ein Administrator diesen Schritt überspringen und direkt mit Schritt 2 beginnen.
2. Der Administrator gibt frei: `sudo scs-cltmanager assign <client-id> <fqdns>`.
3. Die Ausstellung erfolgt separat (Abschnitt 9.3) - die Freigabe ruft `acme.sh` nicht von sich aus auf.

Der Tab „Onboarding“ fasst die Schritte 1-2 in einem Dialog zusammen, wenn ein Client gleichzeitig eine unbestätigte Registrierung und ausstehende Requests hat.

### 9.3. Zertifikate erneuern

`crtrequest.py` ohne `--cert-name` erneuert jedes freigegebene Zertifikat, sobald es fällig ist (siehe unten, Abschnitt 2.4.5 in `TECHNICAL_REFERENCE.de.md`), und stellt freigegebene Anforderungen aus - **planen Sie es ein**; bis dahin führt es nichts aus. Der paketierte Weg ist der mitgelieferte Timer (Abschnitt 4.4), der alle 10 Minuten einen Durchlauf als `sslcrtsrv-issuer` startet:

```
sudo systemctl enable --now sslcrtsrv-crtrequest.timer
```

Ohne systemd (z. B. bei einer Tarball-Installation) erledigt eine Cron-Zeile dasselbe - `crtrequest.py` wechselt von root selbst zu `sslcrtsrv-issuer`, wenn dieser Benutzer existiert (Abschnitt 6.5):

```
# /etc/cron.d/sslcrtsrv - renewal check every 10 minutes
*/10 * * * * root scs-crtrequest --notify
```

Ein Durchlauf, bei dem nichts fällig ist, ist günstig, und die Sperre (Abschnitt 6.5) verhindert, dass sich ein langsamer Durchlauf mit dem nächsten überschneidet - ein kurzes Intervall ist also unproblematisch.

**Wann ein Zertifikat fällig ist:** zu dem Erneuerungszeitpunkt, den die CA per ACME Renewal Information (ARI, RFC 9773) vorschlägt, oder 14 Tage vor Ablauf - je nachdem, was früher eintritt. `acme.sh` wählt den ARI-Zeitpunkt bei der Ausstellung; `crtrequest.py` übernimmt ihn aus dem Zustand von `acme.sh` und fragt die CA etwa einmal täglich erneut, sodass auch eine von der CA vorgezogene Erneuerung (z. B. vor einer Massensperrung) berücksichtigt wird. Bei Let's Encrypt bedeutet das meist eine Erneuerung nach etwa zwei Dritteln der Laufzeit. Ohne ARI (die CA bietet es nicht an) gilt der eigene Zeitplan von `acme.sh`; ohne jeglichen `acme.sh`-Zustand für das Zertifikat allein die 14-Tage-Regel. Die Spalte „Renew at“ von `scs-crtmanager list` und im Certificates-Tab von admintui zeigt das Datum, gekennzeichnet mit `(ARI)` oder `(14d)`.

Die DNS-Delegation wird standardmäßig vor jedem Zertifikat geprüft (Abschnitt 2.5.2 in `TECHNICAL_REFERENCE.de.md`) - ein unbeaufsichtigter Job benötigt also kein Flag, um dieses Sicherheitsnetz zu erhalten; es kostet ein paar DNS-Lookups pro Zertifikat und macht aus einer DNS-Fehlkonfiguration einen klar protokollierten Skip statt eines verwirrenden `acme.sh`-Fehlers. Fügen Sie `--no-check-dns` nur hinzu, wenn dies tatsächlich nicht gewünscht ist (z. B. wenn `dig` nicht installiert ist). Um nur ein einzelnes Zertifikat sofort zu erneuern (oder auszustellen), statt auf den Zeitplan zu warten, verwenden Sie `--cert-name` oder „Issue now“ in `admintui` (Tabs „Certificates“/„Requests“).

In der Crontab-Zeile selbst ist keine Ausgabeumleitung nötig - `crtrequest.py` schreibt bereits eine eigene rotierende Logdatei (`log_dir`/`crtrequest.log`, Abschnitt 10.6), unabhängig davon, wie oder von wo es aufgerufen wird; fügen Sie eine Umleitung nur hinzu, wenn Sie ausdrücklich zusätzlich eine separate Kopie von cron wünschen. Erst `--notify` (Abschnitt 6.5/10.3) sorgt dafür, dass sich für einen solchen Cronjob konfigurierte Administrator-Benachrichtigungen wirklich lohnen - ohne diese Option ist eine fehlgeschlagene unbeaufsichtigte Erneuerung nur durch Lesen dieser Logdatei erkennbar. Die Konsolenausgabe enthält standardmäßig nur Fehler (`crtrequest.log` erhält trotzdem alle schrittweisen Details) - fügen Sie bei einem manuellen, interaktiven Lauf `--verbose` hinzu, wenn Sie den Fortschritt live verfolgen möchten.

### 9.4. DNS- und Ausstellungsfehler diagnostizieren und beheben

1. Führen Sie zuerst `scs-crtrequest --check-dns-only --cert-name <fqdns>` aus (oder „Check DNS“ in `admintui`, pro Zeile oder als Massenaktion) - Abschnitt 2.5.2 in `TECHNICAL_REFERENCE.de.md`. Meldet die Prüfung einen fehlenden oder falschen CNAME, korrigieren Sie den DNS-Eintrag und prüfen Sie erneut, bevor Sie irgendetwas anderes anfassen.
2. Ist DNS in Ordnung, schlägt die Ausstellung aber dennoch fehl, führen Sie den Vorgang erneut mit `--debug-acme` aus, um die ausführliche Ausgabe von `acme.sh` selbst zu erhalten, und prüfen Sie, ob die Zugangsdaten in `DNS_PROVIDER_CONFIG` in `crtrequest_config.json` noch gültig sind (Abschnitt 5.3) - ein abgelaufener oder rotierter PowerDNS-API-Token ist eine häufige Ursache und fällt bei einer Prüfung der DNS-*Delegation* nicht auf, da der CNAME selbst völlig korrekt sein kann, während der dahinterliegende API-Token ungültig geworden ist.
3. Ein Zertifikat, dessen Ausstellung mittendrin fehlgeschlagen ist, hinterlässt niemals einen veralteten Platzhalter (Abschnitt 2.4.3 in `TECHNICAL_REFERENCE.de.md`) - Sie können gefahrlos einfach das zugrunde liegende Problem beheben und es erneut versuchen; ein vorheriger Aufräumschritt ist nicht erforderlich.

### 9.5. Registration Secret rotieren

```
sudo scs-server init --registration-secret <new-secret>
```

aktualisiert, auf eine bestehende Konfiguration angewendet, nur das Secret (wählen Sie bei der Abfrage „update“) und lässt das Identitäts-Schlüsselpaar des Servers sowie alle anderen Einstellungen unverändert. Dies betrifft nur **künftige** Registrierungen - bereits registrierte Clients weisen das Secret nach ihrem ersten `register`-Aufruf nie wieder nach, daher stört eine Rotation niemanden, der bereits onboarded ist. Verteilen Sie das neue Secret wie beim ersten Mal out-of-band an die Client-Administratoren (Abschnitt 2.3.4 in `TECHNICAL_REFERENCE.de.md`).

### 9.6. Tokens des DNS-Providers rotieren

1. Aktualisieren Sie `PDNS_Token` (sowie `PDNS_Url`/`PDNS_ServerId`, falls sich diese ebenfalls geändert haben) in `crtrequest_config.json` (Abschnitt 5.3).
2. Führen Sie `scs-crtrequest --force-dns-refresh` (alle Zertifikate) oder `--force-dns-refresh --cert-name <fqdns>` (ein Zertifikat) aus, um den neuen Token sofort in den gespeicherten Zustand von `acme.sh` zu übernehmen (Abschnitt 2.4.5 in `TECHNICAL_REFERENCE.de.md`), statt auf das reguläre Erneuerungsfenster jedes Zertifikats zu warten. Dies verbraucht pro betroffener Domain eine echte Zertifikatsausstellung - es ist für genau diese bewusste Situation gedacht, nicht für den Routinebetrieb.

### 9.7. Zertifikate manuell hinzufügen oder aktualisieren

Für Zertifikate, die überhaupt nicht über ACME laufen (Abschnitt 2.4.3 in `TECHNICAL_REFERENCE.de.md`):

```
sudo scs-crtmanager addlocal /path/to/key.pem /path/to/cert.pem [/path/to/intermediate.pem]
```

Die FQDNs werden aus dem Zertifikat selbst ausgelesen - Sie müssen sie nicht eintippen. Um die Dateien eines bereits in der Datenbank vorhandenen Zertifikats zu ersetzen (z. B. ein manuell erneuertes kommerzielles Zertifikat) und dabei die bestehenden Berechtigungen aller Clients zu erhalten, verwenden Sie `update` mit derselben Syntax statt `delete` + `addlocal`. Nach dem Hinzufügen funktionieren Anfordern, Freigeben und Abrufen genau wie bei einem per ACME ausgestellten Zertifikat (Abschnitte 9.1-9.2, Abschnitt 2.4.4 in `TECHNICAL_REFERENCE.de.md`).

### 9.8. Zertifikate und Clients löschen

- **Ein Zertifikat**: `sudo scs-crtmanager delete <fqdns-or-id>` (oder in `admintui` im Tab „Certificates“, `Shift+D`) - entfernt auch das zugehörige Arbeitsverzeichnis von `acme.sh` (Abschnitt 2.4.3 in `TECHNICAL_REFERENCE.de.md`). Die Client-Berechtigungen, die auf dieses Zertifikat verwiesen, werden dabei **nicht** angetastet.
- **Den Zugriff eines Clients auf ein Zertifikat**: `sudo scs-cltmanager revoke_permission <client-id> <fqdns>` (oder `all`) - das Zertifikat selbst bleibt unverändert (Abschnitt 2.4.2 in `TECHNICAL_REFERENCE.de.md`).
- **Den Bestätigungsstatus eines Clients**: `sudo scs-cltmanager revoke <client-id>` - setzt den Client auf unbestätigt zurück; seine Zertifikatsberechtigungen bleiben unverändert (Abschnitt 2.4.1 in `TECHNICAL_REFERENCE.de.md`).
- **Einen Client vollständig**: `sudo scs-cltmanager delete <client-id>` (oder in `admintui`, mit Bestätigung) - entfernt auch alle seine Zeilen in `client_certificate_relations` (aktive wie ausstehende); die Zertifikate selbst sowie die Beziehungen anderer Clients zu ihnen bleiben unverändert.

### 9.9. Client-Paket verteilen und aktualisieren

1. Bauen Sie das Client-Paket (Abschnitt 4.1.2/4.2) für die Zielformate, die die Client-Hosts benötigen - `.deb`, generischer Tarball usw.
2. Veröffentlichen Sie es unter dem Namen `<base>-<type>` (`deb`/`rpm`/`tarball`/`windows`), um die automatische Erkennung zu ermöglichen (Abschnitt 2.2.2 in `TECHNICAL_REFERENCE.de.md`) - `sudo scs-server init --client-package sslcrtsrv-client-deb:<path-on-server>:<version>[:<description>]` (wiederholbar, einmal pro Format).
3. Auf jedem Client-Host entweder:
   - Einmalige Einrichtung, danach dauerhaft ein kurzer Befehl: Fügen Sie `"update_package_base": "sslcrtsrv-client"` (und optional `"update_command": "<install command>"`) zu `client_config.json` hinzu (Abschnitt 5.2), danach genügt `scs-client update` - der erkannte Pakettyp der Installation (Abschnitt 2.2.2 in `TECHNICAL_REFERENCE.de.md`) wird automatisch mit der Basis kombiniert; oder
   - Ohne Konfigurationsänderungen: jedes Mal `scs-client update --update-package sslcrtsrv-client-deb --update-command "<install command>"`.

In beiden Fällen lädt und installiert `update` nur dann, wenn die auf dem Server veröffentlichte Version tatsächlich neuer ist als die des Clients. Führen Sie vorher (oder jederzeit) `scs-client listpackages` aus, um genau zu sehen, was der Server aktuell anbietet, ohne etwas herunterzuladen.

Wiederholen Sie Schritt 2, sobald eine neue Client-Version gebaut wurde; Schritt 3 kann auf den Client-Hosts zeitgesteuert (z. B. per cron) ausgeführt werden, um sie ohne manuellen Eingriff auf jedem einzelnen Host aktuell zu halten - sind in `client_config.json` auf diesem Host `notifiers`/`notification_routing` konfiguriert (Abschnitt 10.3/10.3.1), wird ein fehlgeschlagenes unbeaufsichtigtes Update (oder ein erfolgreiches, über `client_update_downloaded`/`client_update_installed`) automatisch gemeldet, ohne dass ein zusätzliches Flag nötig ist. Dasselbe gilt für jeden anderen unbeaufsichtigt ausgeführten Subcommand von `client.py`, z. B. einen `retrieve`-Cronjob, der eine Zertifikatsdatei synchron hält.

### 9.10. ACME-Accounts und Orders verwalten

Dies ist das Gegenstück zu den Abschnitten 9.1-9.2 auf Ebene des ACME-Protokolls - dieselben zugrunde liegenden Administratoraktionen (`confirm`/`assign`), angewendet auf Accounts und Orders, die über `scs-acme-server` (Abschnitt 2.7 in `TECHNICAL_REFERENCE.de.md`) statt über `scs-client` eingegangen sind. Ein Äquivalent in `admintui` gibt es noch nicht (die Tabs „Onboarding“/„Certificates“/„Requests“ zeigen nur Clients und Requests des traditionellen Protokolls) - alles Folgende ist vorerst ausschließlich über `cltmanager.py` möglich.

1. **Ein ACME-Client eines Drittanbieters registriert sich selbst** (mit seinem eigenen Äquivalent zu `certbot register`/`acme.sh --register-account`, auf `acme_external_url` ausgerichtet) - dadurch entsteht eine unbestätigte Zeile mit `client_kind='acme'`, die über `cltmanager.py listall`/`list` neben den traditionellen Clients sichtbar ist.
2. **Bestätigen Sie den Account**, nachdem Sie seinen Thumbprint out-of-band mit der Person verifiziert haben, die diesen ACME-Client kontrolliert (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`):

   ```
   sudo scs-cltmanager acme_confirm <client-id>
   ```

   Die `client-id` ist hier die numerische Datenbank-ID oder der Bezeichner der Form `acme:<thumbprint>`, den `cltmanager.py listall` anzeigt - nichts, was dem ACME-Client selbst bekannt ist.
3. **Der ACME-Client erstellt eine Order** (`new-order`, z. B. `certbot certonly --standalone -d www.example.com`, ausgerichtet auf die Directory-URL dieses Servers, oder der Aufruf im DNS-01-Stil, den seine eigene Dokumentation beschreibt - aus Sicht dieses Servers zählen nur die angeforderten Identifier, nicht welchen Challenge-Typ der Client zu verwenden glaubt). Bis zur Freigabe bricht der Client meist ab (er kennt den Challenge-Typ dieses Servers nicht) und versucht es später erneut; jeder neue Versuch erhält dieselbe offene Order zurück, keine neue.
4. **Geben Sie sie frei**, genau wie einen traditionellen Zertifikats-Request (Abschnitt 2.4.2 in `TECHNICAL_REFERENCE.de.md` / Abschnitt 9.2):

   ```
   sudo scs-cltmanager assign <client-id> <fqdns>
   ```

   Nach der Freigabe ist der `finalize`-Aufruf des ACME-Clients (mit dem er seinen CSR übermittelt) erfolgreich, und die Order wird beim nächsten geplanten Durchlauf von `crtrequest.py` berücksichtigt (Abschnitt 2.4.3 in `TECHNICAL_REFERENCE.de.md` / Abschnitt 6.3) - ein separater ACME-spezifischer Job ist nicht nötig; der geplante Durchlauf (Abschnitt 9.3) arbeitet im selben Lauf auch `acme_orders` ab, abgesichert durch `acme_enabled`. Standardmäßig startet `acme_trigger_crtrequest_on_finalize` (Abschnitt 5.1) direkt nach `finalize` über `sslcrtsrv-crtrequest.path` (Abschnitt 4.4) einen Durchlauf, sodass die Ausstellung meist innerhalb von Sekunden abgeschlossen ist; mit `false` wartet die Order auf den nächsten geplanten Durchlauf.
5. **Der ACME-Client fragt den Status ab und lädt** das Zertifikat selbst herunter, sobald die Ausstellung abgeschlossen ist - auf Seite dieses Servers ist nichts weiter zu tun. `cltmanager.py list <client-id>` (oder `listall`) zeigt den Account und seine Berechtigungen genauso an wie bei einem traditionellen Client.

**Zeitpunkt der Erneuerung:** Das Directory kündigt `renewalInfo` an (ACME Renewal Information, RFC 9773). ACME-Clients, die das unterstützen (`acme.sh`, `certbot`, viele Appliances), fragen `scs-acme-server`, wann jedes Zertifikat zu erneuern ist, und erhalten das von der Upstream-CA dafür vorgeschlagene Fenster, das `crtrequest.py` einmal täglich abruft (Abschnitt 9.3); solange keines vorliegt, zwei Drittel bis drei Viertel der Laufzeit. Die Erneuerungs-Order des Clients nennt das ersetzte Zertifikat (`replaces`), was der Server prüft und speichert.

**Widerrufen oder Löschen eines ACME-Accounts** erfolgt mit genau denselben Befehlen wie bei einem traditionellen Client (Abschnitt 9.8) - `cltmanager.py revoke <client-id>` hebt die Bestätigung auf, `cltmanager.py delete <client-id>` entfernt den Account vollständig, wobei zuvor kaskadierend seine Orders/Zertifikate/Locks gelöscht werden (Abschnitt 3.6 in `TECHNICAL_REFERENCE.de.md`). Es gibt keine ACME-spezifische Variante von `revoke`/`delete`, und es wird auch keine benötigt.

**Bindung eines Accounts an eine bekannte, feste Quell-IP** (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`) - optional und besonders sinnvoll für den ACME-Client einer bekannten Appliance oder Firewall, der immer von derselben Adresse aus anfragt:

```
sudo scs-cltmanager set_allowed_ip <client-id> 203.0.113.5
```

oder ein CIDR-Netz (`203.0.113.0/24`) für einen kleinen, bekannten Bereich. `sudo scs-cltmanager set_allowed_ip <client-id> none` hebt die Bindung wieder auf. Sobald sie gesetzt ist, wird jeder Request für diesen Account - nicht nur `new-order`, sondern jeder per kid authentifizierte Endpoint - gegen die Quell-IP des Requests geprüft; bei Nichtübereinstimmung wird er mit derselben Antwort abgelehnt wie bei einem unbestätigten Account (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`). Lassen Sie sich also nicht beunruhigen, wenn das Binden eines aktuell aktiven Accounts und ein Test von der „falschen“ Adresse genauso aussehen wie ein Bestätigungsproblem - das ist beabsichtigt. Auf das traditionelle Protokoll oder einen Client mit `client_kind='custom'` hat dies keinerlei Auswirkung - nur auf ACME-Accounts. Wenn `scs-acme-server` hinter einem Reverse Proxy läuft (das normale, vorgeschriebene Deployment - Abschnitt 4.6), setzen Sie zusätzlich `acme_trusted_proxy_ip` auf die Adresse dieses Proxys, da sonst jeder Request scheinbar vom Proxy selbst kommt und keine echte Client-IP jemals zu einer Bindung passt - und unabhängig von der Bindung zeigt das Access-Log dann für jeden Request die Adresse des Proxys (oft eine Docker-interne) statt die des echten Clients.

**Diagnose einer hängenden Order**: `crtrequest.py --debug-acme` (Abschnitt 6.5/9.4) liefert für den CSR-Relay-Pfad dieselbe `acme.sh`-Ausgabe wie für den traditionellen Pfad - eine Order, die über ihr erwartetes `Retry-After` hinaus in `processing` verharrt, ist fast immer ein DNS- oder `acme.sh`-Problem, das sich auf dieselbe Weise diagnostizieren lässt (Abschnitt 9.4/11.5), und nichts Spezifisches der ACME-Protokollschicht selbst.

**Unabhängiges Nachvollziehen des RFC-7638-Thumbprints eines RSA-Accounts**, um tatsächlich zu verifizieren, was `cltmanager.py acme_confirm` anzeigt (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`), statt ihm blind zu vertrauen - dafür werden nur `openssl` und ein einfaches `python3` benötigt (kein `josepy`/`cryptography` auf dem Host des Betreibers des ACME-Clients; Byte für Byte gegen den von diesem Server für denselben Schlüssel berechneten Wert verifiziert):

- **certbot** (Account-Schlüssel liegt bereits im JWK-Format vor, unter `/etc/letsencrypt/accounts/<ca-host>/directory/private_key.json`):

  ```
  python3 -c "
  import json, hashlib, base64
  with open('/etc/letsencrypt/accounts/<ca-host>/directory/private_key.json') as f:
      jwk = json.load(f)
  public = {k: jwk[k] for k in ('e', 'kty', 'n')}
  canonical = json.dumps(public, separators=(',', ':'), sort_keys=True)
  print(base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b'=').decode())
  "
  ```

- **acme.sh** (PEM-Account-Schlüssel unter `~/.acme.sh/ca/<ca-host>/account.key` - ein zusätzlicher Schritt, um zunächst die JWK-Felder per `openssl` abzuleiten):

  ```
  python3 -c "
  import subprocess, hashlib, base64, json, re
  key = '$HOME/.acme.sh/ca/<ca-host>/account.key'
  modulus_hex = subprocess.run(['openssl', 'rsa', '-in', key, '-noout', '-modulus'],
                                capture_output=True, text=True, check=True).stdout.strip().split('=')[1]
  text = subprocess.run(['openssl', 'rsa', '-in', key, '-noout', '-text'],
                         capture_output=True, text=True, check=True).stdout
  exponent_hex = re.search(r'publicExponent:\s*\d+\s*\(0x([0-9a-fA-F]+)\)', text).group(1)
  if len(exponent_hex) % 2:
      exponent_hex = '0' + exponent_hex
  def b64url(hexstr):
      b = bytes.fromhex(hexstr).lstrip(b'\x00') or b'\x00'
      return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
  public = {'e': b64url(exponent_hex), 'kty': 'RSA', 'n': b64url(modulus_hex)}
  canonical = json.dumps(public, separators=(',', ':'), sort_keys=True)
  print(base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b'=').decode())
  "
  ```

Beide erzeugen exakt denselben base64url-String, den `cltmanager.py acme_confirm` bzw. die Wortliste von `common/fingerprint_words.py` darstellt (die Wortdarstellung aus Abschnitt 2.3.4 in `TECHNICAL_REFERENCE.de.md` gilt hier identisch) - vergleichen Sie ihn vor dem Bestätigen mit der Anzeige in der Admin-Konsole; das ist dieselbe Disziplin der Out-of-band-Verifikation wie beim Fingerprint-Vergleich des traditionellen Protokolls (Abschnitt 2.4.1 in `TECHNICAL_REFERENCE.de.md`). Beide Rezepte setzen einen RSA-Account-Schlüssel voraus (der Standard bei beiden Clients); ein ECDSA-Account-Schlüssel erfordert eine andere JWK-Struktur (`crv`/`x`/`y` statt `e`/`n`, `kty: "EC"`), die hier nicht behandelt wird.

### 9.11. Auto-Approval für Trusted Clients (manuelles Confirm/Assign überspringen)

Die Schritte `acme_confirm`/`assign` aus Abschnitt 9.10 existieren, damit ein Mensch einmal pro Account und einmal pro fqdns entscheidet, dass ein bestimmter ACME-Client legitim ist. Für eine kleine Anzahl von Geräten, denen der Administrator bereits vertraut und die er direkt kontrolliert (z. B. der eingebaute ACME-Client einer Firewall-Appliance), lässt sich dieser manuelle Schritt über einen **ACME Trust Grant** vollständig überspringen - eine vorab geteilte Zugangsinformation, die der Administrator im Voraus out-of-band erzeugt und die sowohl den Account automatisch bestätigt als auch jeden fqdns automatisch freigibt, der zu einem vom Administrator gewählten Muster passt, ohne weitere Aktion pro Gerät. Dies ist eine bewusste, ausdrückliche Absenkung des Sicherheitsniveaus (Abschnitt 2.7.5 in `TECHNICAL_REFERENCE.de.md`) - verwenden Sie sie nur für Geräte, denen Sie bereits vertrauen, und niemals als Standardweg für das Onboarding.

Es gibt zwei Arten von Zugangsinformationen, da nicht jeder ACME-Client die standardbasierte unterstützt:

- **RFC 8555 External Account Binding (EAB)** - der Standardmechanismus; funktioniert mit jedem spezifikationskonformen ACME-Client, der eine EAB-Konfiguration anbietet (eine Key-ID und ein HMAC-Schlüssel, die als signiertes Objekt zusammen mit `new-account` übermittelt werden):

  ```
  sudo scs-cltmanager acme_create_eab_grant --label "fw1" --allowed-fqdns "*.fw.example.com" --expires 2027-01-01
  ```

  Gibt eine Key-ID und einen HMAC-Schlüssel **genau einmal** aus - kopieren Sie beide sofort in die EAB-Konfiguration des ACME-Clients; sie können danach nicht erneut abgerufen werden (gespeichert wird nur eine verschlüsselte Form). `--expires` ist optional (weglassen oder `never` angeben für einen Grant, der nicht von selbst abläuft).

- **Contact-Feld-Token** - eine Ausweichlösung für Clients ganz ohne EAB-Unterstützung, die die Zugangsinformation stattdessen als Token in einer Plus-Adresse im gewöhnlichen `contact`-/E-Mail-Feld des ACME-Accounts kodiert:

  ```
  sudo scs-cltmanager acme_create_contact_token_grant --label "fw1-legacy" --allowed-fqdns "*.fw.example.com" --domain yourdomain.example
  ```

  Gibt einen String wie `provisioning+7K3f9...@yourdomain.example` aus - fügen Sie ihn unverändert in das E-Mail-/Contact-Feld des ACME-Clients ein (es muss sich nie um ein echtes, zustellbares Postfach handeln). Der `new-account`-Request des Clients ist ansonsten völlig normal; der Server erkennt den eingebetteten Token und bestätigt entsprechend automatisch.

`--allowed-fqdns` ist eine kommagetrennte Liste von Glob-Mustern (z. B. `"*.fw.example.com,*.other.example.com"`), die mit jedem fqdns abgeglichen wird, den der vertrauenswürdige Account später über `new-order` anfordert - ein `*` passt auch über Punkte hinweg (großzügiger als die Single-Label-Regel eines TLS-Wildcard-Zertifikats), sodass `*.example.com` sowohl auf `a.example.com` als auch auf `a.b.example.com` passt. Nur fqdns, die zum Muster passen, werden automatisch freigegeben; alles andere von demselben Account landet weiterhin im normalen ausstehenden Zustand und erfordert wie bei jedem anderen Client ein manuelles `assign`.

Grants sind wiederverwendbar (derselbe Grant kann mehrere Geräte einrichten oder dasselbe Gerät, das sich mit einem neuen Schlüssel erneut registriert), bis sie widerrufen werden oder ihr optionales Ablaufdatum erreicht ist:

```
sudo scs-cltmanager acme_list_trust_grants
sudo scs-cltmanager acme_revoke_trust_grant <grant-id>
```

Das Widerrufen eines Grants verhindert sofort jede neue Freigabe durch ihn, wirkt sich aber nie rückwirkend auf einen Account oder eine fqdns-Berechtigung aus, die er bereits gewährt hat - genau wie das Widerrufen eines normalen `assign` ein bereits ausgestelltes Zertifikat nie rückgängig macht. Ein Administrator erhält weiterhin für jeden per Trust Grant angelegten Account eine Registrierungsbenachrichtigung (Abschnitt 10), die so formuliert ist, dass sie eine automatische Bestätigung statt „waiting to be confirmed“ meldet - taucht auf diese Weise ein unerwartetes Gerät auf, widerrufen Sie den Grant sofort.

Die Verwaltung von Trust Grants wird von `admintui` noch nicht unterstützt - nur über `cltmanager.py`, entsprechend dem aktuellen Umfang von Abschnitt 9.10.

### 9.12. Konfigurationsbeispiele für gerätespezifische ACME-Clients

Ein wachsender Katalog verifiziert funktionierender Anleitungen, wie Sie den eingebauten ACME-Client eines bestimmten realen Geräts auf diesen Server ausrichten - die Abschnitte 9.10/9.11 beschreiben die administrative Seite abstrakt; dieser Abschnitt enthält konkrete Gerätekonfigurationen zum Kopieren und Einfügen. Jedes Gerät erhält einen eigenen nummerierten Unterabschnitt (9.12.1, 9.12.2, ...), damit neue Geräte jederzeit angehängt werden können, ohne die anderen neu zu nummerieren.

Jedes Gerätebeispiel umfasst **zwei voneinander unabhängige Varianten**, denn welche zutrifft, hängt ausschließlich davon ab, wie sehr Sie dem jeweiligen Gerät vertrauen und ob sein ACME-Client EAB unterstützt (Abschnitt 9.11):

- **Variante A: Vorab bestätigt (Trust Grant, Zero-Touch).** Der Administrator erzeugt im Voraus einen Trust Grant (Abschnitt 9.11); der ACME-Client des Geräts wird mit der resultierenden Zugangsinformation konfiguriert (EAB-Key-ID/HMAC-Schlüssel oder Contact-Feld-Token, je nachdem, was das Gerät unterstützt); Registrierung, Bestätigung und Freigabe der Zertifikatsberechtigung erfolgen automatisch in dem Moment, in dem das Gerät erstmals mit diesem Server kommuniziert - ohne jemals einen administrativen Schritt pro Gerät.
- **Variante B: Bei Bedarf (manuelle Autorisierung).** Der ACME-Client des Geräts wird ohne Besonderheiten konfiguriert - eine einfache Kontakt-E-Mail, kein Grant. Er registriert sich selbst genau wie jeder andere ACME-Client (Abschnitt 9.10); anschließend führt ein Administrator einmalig out-of-band `cltmanager.py acme_confirm` und `assign` aus, genau wie beim Onboarding jedes anderen neuen Clients.

Keine der beiden Varianten ist „richtiger“ als die andere - Variante A tauscht ein wenig Sicherheitsniveau (der Vorbehalt aus Abschnitt 9.11 zum Risiko einer vorab geteilten Zugangsinformation) gegen ein Zero-Touch-Onboarding eines Geräts, dem Sie bereits vertrauen; Variante B behält den vollständigen manuellen Verifikationsschritt für ein Gerät bei, das ein Mensch ausdrücklich freigeben soll, um den Preis dieser einmaligen administrativen Aktion pro Gerät.


#### 9.12.1. acme.sh

Nicht zu verwechseln mit der davon völlig getrennten Nutzung von `acme.sh` durch `crtrequest.py`, um mit einer echten *Upstream*-CA zu kommunizieren (Abschnitt 6.5/9.3) - hier läuft `acme.sh` auf einem *anderen*, nachgelagerten Host und wird als gewöhnlicher ACME-Client verwendet, der *auf* diesen Server ausgerichtet ist, genau wie im FortiGate-Beispiel oben. Richten Sie ihn als benutzerdefinierten/privaten CA-Server auf das Directory von `acme_external_url` aus; ein spezieller Build oder ein Plugin ist nicht erforderlich.

Anders als FortiGate ≤7.4 unterstützt `acme.sh` RFC 8555 External Account Binding nativ und direkt - bevorzugen Sie es für Variante A unten gegenüber der Contact-Token-Ausweichlösung (Abschnitt 9.11).

##### Variante A: Vorab bestätigt per EAB-Trust-Grant

1. **Administrator: Grant erstellen**, beschränkt auf die fqdns, die dieser Host anfordern darf:

   ```
   sudo scs-cltmanager acme_create_eab_grant --label "acme-sh-host1" --allowed-fqdns "host1.example.com"
   ```

2. **acme.sh: Account registrieren**, mit der ausgegebenen Key-ID bzw. dem HMAC-Schlüssel:

   ```
   acme.sh --register-account \
     --server https://ca.example.com/acme/directory \
     -m admin@example.com \
     --eab-kid '<key ID from step 1>' \
     --eab-hmac-key '<HMAC key from step 1>'
   ```

3. **acme.sh: Zertifikat ausstellen**:

   ```
   acme.sh --issue -d host1.example.com --server https://ca.example.com/acme/directory
   ```

4. **Überprüfen**: `Uses`/`Last used` in `acme_list_trust_grants` wurden hochgezählt, und das Zertifikat wird ausgestellt, ohne dass zu irgendeinem Zeitpunkt eine administrative Aktion nötig ist.

##### Variante B: Bei Bedarf mit manueller Autorisierung

1. **acme.sh: einfach registrieren**, ohne EAB:

   ```
   acme.sh --register-account --server https://ca.example.com/acme/directory -m admin@example.com
   ```

2. **acme.sh: Ausstellung versuchen** - dies gelingt noch nicht:

   ```
   acme.sh --issue -d host1.example.com --server https://ca.example.com/acme/directory
   ```

3. **Administrator: bestätigen und freigeben**, einmalig (Abschnitt 9.10):

   ```
   sudo scs-cltmanager acme_confirm <client-id>
   sudo scs-cltmanager assign <client-id> host1.example.com
   ```

4. **acme.sh: erneut versuchen** mit `--issue` (oder den eigenen, per cron gesteuerten `--renew`-Lauf übernehmen lassen).

**Ein Vorbehalt speziell zu Variante B, den Sie lesen sollten, bevor Sie sich im Produktivbetrieb darauf verlassen**: Die Autorisierung dieses Servers basiert auf der Freigabe durch den Administrator, nicht auf einer echten DNS-01-/HTTP-01-Challenge (Abschnitt 9.11/Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`) - die Autorisierung wird einfach gültig, sobald `assign` ausgeführt wird, ohne dass tatsächlich etwas über das Netz gelöst wird. Ob die Challenge-Auswahllogik von `acme.sh` es toleriert, eine Autorisierung abzufragen, die noch auf die Freigabe durch den Administrator wartet (statt bei einem unbekannten Challenge-Typ mit einem Fehler abzubrechen), wurde in diesem Projekt **nicht durchgängig verifiziert** - dies ist dieselbe offene Frage, die die Risikoliste in `ACME_SERVER_DESIGN.md` bereits allgemein für echte ACME-Clients aufführt. Variante A umgeht die Frage vollständig, da der fqdns bereits freigegeben ist, bevor `acme.sh` überhaupt anfragt. Wenn Sie sich mit `acme.sh` auf Variante B verlassen, testen Sie zuvor selbst genau diesen Ablauf.

#### 9.12.2. FortiGate (FortiOS bis 7.4)

FortiOS-Versionen vor 7.6.3 bieten in ihrer ACME-Konfiguration keine EAB-Unterstützung. **Für Variante A kommt in diesem Versionsbereich nur die Contact-Token-Methode in Frage**.

FortiOS verteilt das ACME-Enrollment auf zwei getrennte CLI-Konfigurationsbäume - `config system acme` legt fest, auf welchem Interface die FortiGate ACME-Challenges beantwortet (einmalig und global erforderlich, unabhängig davon, wie viele Zertifikate danach ACME verwenden), und in `config vpn certificate local` wird das Enrollment jedes einzelnen Zertifikats tatsächlich definiert (CA-URL, Domain, Kontakt-E-Mail). Beide der folgenden Schritte sind nötig; ohne `config system acme` hat die FortiGate überhaupt kein Interface, auf dem sie die HTTP-01-/TLS-ALPN-01-Challenge beantworten kann.

##### Variante A: Vorab bestätigt per Contact-Token-Trust-Grant

1. **Administrator: Grant erstellen**, beschränkt auf das fqdns-Muster, das diese spezielle FortiGate überhaupt anfordern darf:

   ```
   scs-cltmanager acme_create_contact_token_grant --label SOME_HOST_ID --allowed-fqdns "host1.example.com"
   ```

2. **FortiGate: Interface für die Beantwortung der Challenges auswählen** (nur einmal pro Gerät nötig, nicht pro Zertifikat):

   ```
   config system acme
       set interface "wan1"
   end
   ```

„wan1“ ist hier das externe WAN-Interface der Firewall - passen Sie es an Ihre Umgebung an.


3. **FortiGate: ACME-Enrollment konfigurieren**, mit genau dem String `provisioning+<token>@...`, den der obige Befehl ausgegeben hat, als E-Mail-Feld:

   ```
   config vpn certificate local
       edit "ACME-TEST"
           set enroll-protocol acme2
           set acme-ca-url "https://ca.example.com/acme/directory"
           set acme-domain "host1.example.com"
           set acme-email "<code from scs-cltmanager>"
       next
   end
   ```
  **Bitte beachten Sie: sslcrtsrv stellt Ihnen zwar problemlos Multi-Domain- und Wildcard-Zertifikate bereit, diese Art der Konfiguration von Zertifikats-Requests auf der FortiGate erlaubt jedoch nur bestimmte Zertifikate für einzelne Hosts.**

4. **Überprüfen**: Der Zertifikats-Request des Geräts sollte ganz ohne einen Schritt `cltmanager.py acme_confirm`/`assign` abgeschlossen werden - prüfen Sie mit `scs-cltmanager acme_list_trust_grants`, dass `Uses`/`Last used` hochgezählt wurden, und dass `scs-crtmanager list --requested` (oder `listall`) den fqdns bereits als `requested`/freigegeben statt als `unassigned` anzeigt.

##### Variante B: Bei Bedarf mit manueller Autorisierung

1. **FortiGate: Interface für die Beantwortung der Challenges auswählen** (überspringen, wenn bereits für ein anderes Zertifikat auf diesem Gerät erledigt):

   ```
   config system acme
       set interface "wan1"
   end
   ```

„wan1“ ist hier das externe WAN-Interface der Firewall - passen Sie es an Ihre Umgebung an.

2. **FortiGate: ACME-Enrollment konfigurieren**, mit einer einfachen, gewöhnlichen Kontakt-E-Mail (kein Token, keine besondere Formatierung):

   ```
   config vpn certificate local
       edit "ACME-TEST"
           set enroll-protocol acme2
           set acme-ca-url "https://ca.example.com/acme/directory"
           set acme-domain "host1.example.com"
           set acme-email "<some email address, not checked>"
       next
   end
   ```

3. **Administrator: bestätigen und freigeben**, einmalig, genau wie bei jedem anderen neuen ACME-Client (Abschnitt 9.10):

   ```
   sudo scs-cltmanager acme_confirm <client-id>
   sudo scs-cltmanager assign <client-id> <fqdns>
   ```

4. **Überprüfen**: Der nächste `finalize`- bzw. Erneuerungsversuch der FortiGate gelingt, sobald der nächste geplante Durchlauf von `crtrequest.py` (Abschnitt 9.3) die nun freigegebene Order übernimmt - oder direkt nach diesem `finalize`, wenn der sofortige Auslöser aus Abschnitt 9.10 aktiviert ist.

---

### 9.13. Netblock- und GeoIP-Zugriffskontrolle

Sowohl `scs-server` als auch `scs-acme-server` unterstützen eine optionale Allowlist und Denylist für Netblocks/Subnetze sowie eine optionale GeoIP-Allowlist und -Denylist auf Länderebene, die festlegen, welche Quell-IPs ihre(n) Listening-Port(s) überhaupt erreichen dürfen - unabhängig von und *vor* der eigenen Authentifizierung beider Server (Registrierungsnachweis/Nachrichtensignaturen beim traditionellen Protokoll, JWS-Verifikation bei ACME) sowie der bestehenden IP-Bindung pro ACME-Account (Abschnitt 9.10) geprüft. Es handelt sich um grobe, vom Administrator konfigurierte Perimeterkontrollen, die keinen der beiden Mechanismen ersetzen - und speziell der GeoIP-Länderabgleich lässt sich von jedem trivial umgehen, der sich über ein VPN oder einen Proxy-Austrittspunkt in einem erlaubten Land verbindet. Betrachten Sie ihn als Mittel, die Angriffsfläche für massenhaften, regional gebündelten Traffic zu verringern (opportunistisches Scanning, auf bestimmte Regionen konzentrierte Credential-Stuffing-Botnetze), nicht als Schutz gegen einen gezielten Angreifer.

**Konfiguration** (Abschnitt 5.1): `allowed_networks`/`denied_networks` für `scs-server`, `acme_allowed_networks`/`acme_denied_networks` für `scs-acme-server`. Jeder Eintrag ist eine Liste einzelner IPs oder CIDR-Bereiche, IPv4 oder IPv6 (z. B. `["10.0.0.0/8", "203.0.113.5", "2001:db8::/32"]`). Alle vier sind standardmäßig nicht gesetzt/leer, d. h. es gibt keine Einschränkung - die Funktion ist vollständig opt-in. Für keine davon gibt es bisher ein Flag in `init`/`admintui`; bearbeiten Sie `server_config.json` von Hand, und beide Server übernehmen die Änderung automatisch (beide überwachen bereits ihre Konfigurationsdatei auf Änderungen und starten sich neu, um sie anzuwenden - derselbe Mechanismus, auf den sich bereits `bind_also`/`acme_trusted_proxy_ip` stützen).

**Reihenfolge der Auswertung** (übliche Firewall-ACL-Semantik, für beide Server identisch angewendet):
1. Passt die Quelladresse zu einem Eintrag in der Denylist, wird die Verbindung bzw. der Request abgelehnt - immer, selbst wenn sie auch zur Allowlist passen würde.
2. Andernfalls gilt: Ist die Allowlist nicht leer, wird die Verbindung bzw. der Request nur zugelassen, wenn die Adresse zu einem ihrer Einträge passt.
3. Andernfalls (keine Allowlist konfiguriert, nicht abgelehnt) wird sie zugelassen.

Ein fehlerhafter Eintrag in einer der Listen wird zum Prüfzeitpunkt einzeln protokolliert und übersprungen, statt den Start zu blockieren oder den Rest der Liste unbrauchbar zu machen - dieselbe nachsichtige Behandlung pro Eintrag, die `bind_also` bereits für einen fehlerhaften `HOST:PORT`-String verwendet. Diese „Reihenfolge der Auswertung“ beschreibt die Netblock-ACL für sich allein; wie sie mit GeoIP zusammenwirkt, sobald beide konfiguriert sind, ist weiter unten beschrieben.

**GeoIP-Konfiguration** (Abschnitt 5.1): `geoip_backend` (`"maxmind"`, der Standard, oder `"ip2location"`) und `geoip_database_path` werden von beiden Servern gemeinsam genutzt - es muss immer nur eine einzige GeoIP-Datenbankdatei bereitgestellt werden. `allowed_countries`/`denied_countries` für `scs-server` sowie `acme_allowed_countries`/`acme_denied_countries` für `scs-acme-server` nehmen jeweils eine Liste von Ländercodes nach ISO 3166-1 alpha-2 auf (z. B. `["DE", "AT", "CH"]`), abgeglichen ohne Beachtung der Groß-/Kleinschreibung. Die Datenbank selbst wird nie mitgeliefert - stellen Sie eine MaxMind-DB-Datenbank (`.mmdb`) auf Länder- oder Stadtebene bereit (MaxMinds eigene GeoLite2-Country-Datenbank, eine kommerzielle GeoIP2-Datenbank oder ein `.mmdb`-Export eines anderen Anbieters wie DB-IP oder IPinfo funktionieren unter dem Backend `"maxmind"` alle identisch, da sie dasselbe Dateiformat verwenden) oder eine IP2Location-Datenbank (`.BIN`) unter dem Backend `"ip2location"`.

**Installation der Backend-Bibliothek** (keine von beiden wird standardmäßig installiert - siehe Abschnitt 2.2):

1. **Für `"maxmind"` (der Standard):** `apt install python3-maxminddb` unter Debian/Ubuntu, oder `pip install sslcrtsrv[maxmind]` (Tarball-/pip-Installationen) bzw. einfach `pip install maxminddb` in dieselbe virtuelle Umgebung. Stellen Sie anschließend selbst eine `.mmdb`-Datei bereit - z. B. eine kostenlose MaxMind-GeoLite2-Country-Datenbank (erfordert ein kostenloses MaxMind-Konto und einen Lizenzschlüssel, siehe MaxMinds eigene Dokumentation zu `geoipupdate`) oder eine kommerzielle GeoIP2-Datenbank; ein `.mmdb`-Export von DB-IP oder IPinfo funktioniert identisch.
2. **Für `"ip2location"`:** Für diese Bibliothek gibt es kein Debian-Paket - `pip install sslcrtsrv[ip2location]` oder `pip install IP2Location` in dieselbe Umgebung, in der `scs-server`/`scs-acme-server` laufen, auch bei einer ansonsten `.deb`-basierten Installation. Stellen Sie anschließend eine IP2Location-Datenbank (`.BIN`) bereit (kostenlose LITE-Datenbanken gibt es auf der Website von IP2Location, oder ein kommerzielles Abonnement für häufiger aktualisierte/genauere Daten).

In beiden Fällen setzen Sie `geoip_database_path` auf den Ablageort der Datei und (bei Verwendung von `"ip2location"`) `geoip_backend` auf `"ip2location"` - `scs-server`/`scs-acme-server` übernehmen dies beim nächsten Neustart oder bei der nächsten Änderung der Konfigurationsdatei wie jede andere Einstellung. Ist die Bibliothek für das konfigurierte `geoip_backend` nicht tatsächlich installiert, schlägt das Laden der Datenbank genauso fehl wie bei einer fehlenden/beschädigten Datei (siehe unten) - protokolliert und per Benachrichtigung gemeldet, kein Absturz beim Start.

**Kombination von Netblock- und GeoIP-Prüfungen.** Jede Adresse wird durch den ersten der folgenden Punkte entschieden, der zutrifft:
1. Passt zu einem Eintrag in `allowed_networks` -> **zugelassen**, endgültig (GeoIP wird nie befragt).
2. Passt zu einem Eintrag in `denied_networks` -> **abgelehnt**, endgültig.
3. Ihr aufgelöstes Land passt zu `allowed_countries` -> **zugelassen**, endgültig.
4. Ihr aufgelöstes Land passt zu `denied_countries` -> **abgelehnt**, endgültig.
5. Nichts davon hat gepasst -> `access_control_default`/`acme_access_control_default` entscheidet.

Die Schritte 1 und 2 sind ein echter *Treffer* auf eine aufgeführte IP bzw. einen CIDR-Bereich - ein präziseres, bewusst gesetztes Signal als eine Länderzuordnung nach bestem Bemühen, daher ist jeder der beiden endgültig und überspringt GeoIP vollständig. Eine nicht leere `allowed_networks`, die eine bestimmte Adresse lediglich nicht *abdeckt*, ist etwas anderes: Für sich genommen ist das keine Ablehnung, und GeoIP erhält über Schritt 3 trotzdem die Gelegenheit, sie zuzulassen. Hat jedoch auch GeoIP keine Aussage (nicht konfiguriert, oder das Land der Adresse passt weder zu `allowed_countries` noch zu `denied_countries`), führt diese nicht passende `allowed_networks` letztlich doch zur Ablehnung der Adresse, statt auf `access_control_default` durchzufallen - ein Administrator, der `allowed_networks` ohne jede GeoIP-Beteiligung konfiguriert hat, hat bewusst „nur diese Adressen“ entschieden, und `access_control_default` (häufig `"allow"`) darf nicht stillschweigend alles andere durchlassen, nur weil GeoIP nie tatsächlich befragt wurde. (Dieselbe Reihenfolge gilt innerhalb der eigenen `acme_`-Felder von `scs-acme-server`, unabhängig von denen des traditionellen Servers.)

**`access_control_default`/`acme_access_control_default`** greift nur, wenn keiner der obigen Punkte überhaupt eine Aussage getroffen hat (keine Listen konfiguriert, oder `allowed_networks` tatsächlich leer und nichts anderes hat gepasst): `"allow"` (der Standard - ist überhaupt keine Einschränkung konfiguriert, gibt es keine Einschränkung; das ursprüngliche Verhalten dieser Funktion) oder `"deny"` (Zugriff erfordert eine ausdrückliche Freigabe durch die Netblock-ACL, die GeoIP-ACL oder beide). Ein unbekannter Wert wird mit einer protokollierten Warnung als `"allow"` behandelt, statt dass ein unbemerkter Tippfehler stillschweigend jeden Client aussperrt.

**Details zur Ablehnung im Log.** Jede abgelehnte Verbindung bzw. jeder abgelehnte Request wird mit dem Grund protokolliert - `Refusing connection from <address>: <reason>` von `scs-server`, `Refusing <METHOD> <path> from <address>: <reason>` von `scs-acme-server` -, wobei der Grund den Schritt von oben nennt, der tatsächlich entschieden hat: die Netblock-Liste mit dem passenden Subnetz (z. B. `denied_networks (203.0.113.0/24)`, oder nur `allowed_networks`, wenn eine nicht leere Allowlist die Adresse nicht abgedeckt hat und auch GeoIP keine Aussage hatte), die Länderliste mit dem aufgelösten Land (z. B. `denied_countries (country=RU)`) für die Schritte 3/4, oder `access_control_default=deny` für Schritt 5. Die eigenen Listen von `scs-acme-server` erscheinen unter ihren Namen mit dem Präfix `acme_` (z. B. `acme_denied_networks (...)`).

**Wenn die GeoIP-Datenbank nicht geladen werden kann** (fehlender Pfad, unlesbare Datei, falsches Format für das konfigurierte `geoip_backend` oder ein unbekannter Wert für `geoip_backend`), werden die länderbasierten Prüfungen deaktiviert - die Netblock-ACL (falls konfiguriert) bleibt davon unberührt, und keiner der beiden Server verweigert wegen eines GeoIP-Problems den Start oder stellt den Betrieb ein. Das geschieht nie stillschweigend: Ein Ladefehler löst immer eine Admin-Benachrichtigung (Abschnitt 10) über die konfigurierten Notifier aus, zusätzlich zu einem Eintrag im Server-Log - gerade damit eine beschädigte oder noch nicht bereitgestellte Datenbank `denied_countries`/`acme_denied_countries` nicht unbemerkt außer Kraft setzt. Ein Administrator, der sich ausschließlich auf GeoIP-Listen ohne konfigurierte Netblock-Listen verlässt, sollte sich bewusst sein, dass dieser Fehlerfall „keine Ländereinschränkung“ bedeutet, bis die Datenbank repariert ist, und nicht „Server nicht erreichbar“.

Die Datenbankdatei wird auf Austausch genauso überwacht wie `server_config.json` selbst - das Einspielen einer aktualisierten Datei (z. B. über einen monatlichen `geoipupdate`-/DB-IP-Cronjob) löst dasselbe automatische Neustart-zum-Übernehmen-Verhalten aus wie eine Konfigurationsänderung, ohne manuelles Eingreifen.

**Schützen Sie die Datenbankdatei wie jede andere konfigurationsnahe Datei:** Sie ist nicht vertraulich, aber eine lokal beschreibbare `.mmdb`-/`.BIN`-Datei ist ein Manipulationsvektor - ein lokaler Benutzer, der sie überschreiben kann, könnte beeinflussen, welche Länder als erlaubt aufgelöst werden. Halten Sie sie nur für den Eigentümer beschreibbar (z. B. im Besitz von root, nicht für alle beschreibbar) - dieselbe Disziplin, die bereits für `server_config.json` gilt.

**Wo die Prüfung stattfindet und was ein abgelehnter Aufrufer sieht:**
- `scs-server`: Prüfung unmittelbar nach `accept()`, bevor die Verbindung an irgendeine Protokollverarbeitung übergeben wird - bei einer abgelehnten Quelle wird der Socket sofort geschlossen, ohne dass überhaupt etwas zurückgesendet wird (nicht unterscheidbar davon, dass auf diesem Port nichts lauscht).
- `scs-acme-server`: Prüfung vor dem Routen-Matching, noch bevor der Request-Body gelesen und bevor eine Datenbanksitzung geöffnet wird - dies deckt jeden Endpoint ab, einschließlich der nicht authentifizierten `directory`/`new-nonce`/`intermediate`. Eine abgelehnte Quelle erhält ein bloßes `403 Forbidden` ohne Body (kein ACME-„problem document“), sodass sich daraus kein Fingerprinting ableiten lässt, ob es sich speziell um einen ACME-Server oder um einen Port ohne Dienst dahinter handelt.

**Native vs. weitergeleitete Adresse bei `scs-acme-server`:** Da `scs-acme-server` normalerweise hinter einem obligatorischen Reverse Proxy läuft (Abschnitt 4.6), ist die tatsächlich auf TCP-Ebene sichtbare Adresse meist die des Proxys und nicht die des echten ACME-Clients. Standardmäßig prüfen `acme_allowed_networks`/`acme_denied_networks` diese direkte (native) Peer-Adresse - die richtige Wahl, wenn das Ziel ist einzuschränken, *welche Hosts den ACME-Port überhaupt erreichen dürfen* (z. B. nur der Reverse Proxy selbst oder ein internes Management-Netz, das ebenfalls einen Weg dorthin hat). Setzen Sie `acme_access_control_use_forwarded_ip` auf `true`, um stattdessen die Adresse des echten Clients zu prüfen; dabei wird dieselbe Auflösung über Trusted Proxy/`X-Forwarded-For` wiederverwendet, auf die sich bereits die IP-Bindung stützt (Abschnitt 9.10) - dies führt nur dann zu einem anderen Ergebnis als die native Adresse, wenn zusätzlich `acme_trusted_proxy_ip` (Abschnitt 5.1) auf die tatsächliche Adresse des Proxys konfiguriert ist; ist dieser Wert nicht gesetzt, wird `X-Forwarded-For` unabhängig von dieser Einstellung nie vertraut, genau wie beim Verhalten der IP-Bindung. `acme_allowed_countries`/`acme_denied_countries` lösen das Land genau dieser Adresse auf - es gibt keine eigene GeoIP-spezifische Weiterleitungseinstellung -, sodass die GeoIP-Prüfung beim Aktivieren von `acme_access_control_use_forwarded_ip` dieselbe `X-Forwarded-For`-Spoofing-Anfälligkeit erbt, die bereits für die Netblock-ACL dokumentiert ist (`docs/internal/security/SECURITY_FINDINGS.md`, Finding #18): Ein Reverse Proxy, der einen eingehenden `X-Forwarded-For`-Header nicht entfernt bzw. validiert, erlaubt einem Client, sowohl über seine Netzwerkadresse als auch über sein Land zu lügen.

**Beispiel:** Das traditionelle Protokoll wird nach Land auf Clients in Deutschland/Österreich/Schweiz beschränkt, mit einer ausdrücklichen Ausnahme für eine bekannte, vertrauenswürdige Adresse außerhalb dieser Region (z. B. den Reise-Laptop eines Administrators), die unabhängig von ihrer Geolokalisierung zugelassen wird; getrennt davon wird ACME nur für die eigene Adresse des Reverse Proxys zugelassen (Defense in Depth - der Proxy soll das Einzige sein, das jemals direkt mit `scs-acme-server` kommuniziert), ganz unabhängig vom Land. Beachten Sie, dass `allowed_networks`/`acme_allowed_networks` und `allowed_countries`/`acme_allowed_countries` hier nicht einfach kombiniert werden - siehe die obige Vorrangregel dazu, warum `acme_allowed_countries` keine Wirkung hätte, wenn es zusätzlich zu `acme_allowed_networks` gesetzt wäre:
```json
{
  "geoip_database_path": "/etc/sslcrtsrv/GeoLite2-Country.mmdb",
  "allowed_countries": ["DE", "AT", "CH"],
  "allowed_networks": ["203.0.113.50/32"],
  "acme_allowed_networks": ["10.20.0.5"]
}
```

---

### 9.14. systemd-Hardening

Beide mitgelieferten Units (`sslcrtsrv-server.service`, `sslcrtsrv-acme-server.service`) setzen die folgenden `[Service]`-Direktiven, zusätzlich dazu, dass sie bereits unter dem dedizierten, unprivilegierten Benutzer `sslcrtsrv` laufen (Abschnitt 4.4):

| Direktive | Wirkung |
|---|---|
| `NoNewPrivileges=true` | Der Prozess (und alles, was er per exec startet) kann niemals neue Privilegien erlangen, z. B. über ein setuid-Binary. |
| `ProtectSystem=strict` | Das gesamte Dateisystem ist für den Prozess schreibgeschützt, mit Ausnahme von `/tmp`/`/dev`/usw. und allem, was `ReadWritePaths` ausdrücklich aufführt. |
| `ProtectHome=true` | `/home`, `/root` und `/run/user` sind nicht zugänglich. |
| `PrivateTmp=true` | Ein privates `/tmp`, isoliert vom Rest des Systems. |
| `ReadWritePaths=/opt/sslcrtsrv /etc/sslcrtsrv` | Die beiden Pfade, in die dieser Prozess tatsächlich schreiben muss - siehe den Hinweis unten, falls Sie einen davon verlagert haben. |
| `CapabilityBoundingSet=` | Überhaupt keine Linux-Capabilities - keiner der beiden Prozesse benötigt jemals eine (beide binden unprivilegierte Ports). |

`sslcrtsrv-crtrequest.service` (Abschnitt 4.4) läuft stattdessen als `sslcrtsrv-issuer`, mit nur `ReadWritePaths=/opt/sslcrtsrv` - es schreibt nie nach `/etc/sslcrtsrv` - und diesen zusätzlichen Direktiven:

| Direktive | Wirkung |
|---|---|
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` | Nur IP-Sockets (DNS-API, CA, `dig`), lokale Sockets (Syslog) und Netlink (Interface-Abfrage von `dig`). |
| `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true` | Keine Änderungen an Kernel-Einstellungen, Modulen oder Control Groups. |
| `LockPersonality=true`, `RestrictSUIDSGID=true` | Kein Wechsel der Ausführungsdomäne und kein Anlegen von setuid-/setgid-Dateien. |
| `UMask=0007` | Angelegte Dateien bleiben für die gemeinsame Datenbank und das Log-Verzeichnis für die Gruppe beschreibbar. |

`systemd-analyze security sslcrtsrv-crtrequest.service` bewertet das Ergebnis.

**Wenn Sie `data_dir`/`cert_home_dir`/`--config` von ihren Standardorten wegverlagert haben** (Abschnitt 5.1), muss auch der neue Ort zu `ReadWritePaths` hinzugefügt werden, da `ProtectSystem=strict` ihn sonst schreibgeschützt macht und Start bzw. Schreibvorgänge fehlschlagen - wie genau, beschreibt der Hinweis in Abschnitt 4.4 (ein Drop-in per `systemctl edit`, keine Bearbeitung der paketierten Unit-Datei). Führen Sie `systemd-analyze security sslcrtsrv-server`/`sslcrtsrv-acme-server` aus, um den resultierenden Exposure-Score zu sehen.

### 9.15. Private Schlüssel beim Client (CSR-Modus)

Standardmäßig erzeugt der Server den privaten Schlüssel jedes Zertifikats, speichert ihn verschlüsselt und gibt ihn an jeden für dieses Zertifikat autorisierten Client aus. Im CSR-Modus erzeugt und behält der Client den Schlüssel; der Server sieht nur einen CSR und das ausgestellte Zertifikat. Das ist sinnvoll, wenn der Server-Betreiber die Schlüssel nicht besitzen darf, etwa bei einem ISP, der Kunden-Hosts versorgt. Der Client wählt den Modus pro Zertifikat; der Server braucht dafür keine Konfiguration.

**Zertifikat im CSR-Modus anfordern:**

```
scs-client request www.example.com,example.com --csr
```

Der Client erzeugt seinen Schlüssel `default` (Typ aus `csr_defaults.key_type`, Standard ECDSA P-256), sofern er noch nicht existiert, erstellt einen CSR für genau die angeforderten Namen mit den Subject-Feldern aus `csr_defaults.subject` (Abschnitt 5.2) und sendet ihn. Der Administrator bestätigt und weist wie gewohnt zu (Abschnitt 9.2); Anforderungsliste und Berechtigungsliste des Clients zeigen in der Spalte *Key* `client`.

**Ein gemeinsamer Schlüssel oder mehrere:** Jedes Zertifikat im CSR-Modus verwendet den Schlüssel `default`, sofern `--key-name` keinen anderen nennt. Verwenden Sie getrennte Schlüssel pro Zertifikat oder pro Gruppe, z. B. `--key-name dmz`. `--key-type` gilt nur beim Erzeugen des genannten Schlüssels; ein anderer Typ als der eines bestehenden Schlüssels ist ein Fehler.

**Ausstellung:** `crtrequest.py` signiert den gespeicherten CSR per `acme.sh --signcsr` in einem eigenen acme.sh-Home pro Client (Abschnitt 8.1.3) und speichert das Zertifikat in der Relation dieses Clients. Jeder Client im CSR-Modus erhält daher sein eigenes Zertifikat, auch wenn mehrere Clients dieselben Namen verwenden. Es wird wie jedes andere Zertifikat erneuert (Abschnitt 9.3), indem der gespeicherte CSR erneut signiert wird; der Schlüssel ändert sich nur durch seine Laufzeit oder `rekey` (siehe unten). Nach einem fehlgeschlagenen Versuch wartet der Batch-Lauf eine Stunde, bevor er das Zertifikat dieses Clients erneut versucht; `crtrequest.py --cert-name` und *Issue now* in admintui versuchen es sofort.

**Abrufen:** `scs-client retrieve` funktioniert wie gewohnt. Der Server sendet nur Zertifikat und Kette; der Client ergänzt seinen eigenen passenden Schlüssel (`--key`, `--combined`, `--all`). Passt kein lokaler Schlüssel zum Zertifikat, wird nichts geschrieben.

**Schlüssel wechseln** mit `rekey`:

```
scs-client rekey                    # Schlüssel "default"
scs-client rekey --key-name dmz     # ein benannter Schlüssel
scs-client rekey --all --key-type ec-384
```

Der Befehl erzeugt einen neuen Schlüssel, sendet für jedes Zertifikat, das ihn verwendet, einen neuen CSR, und der Server stellt beim nächsten Lauf neu aus. Mit `--at-renewal` behält der Server die aktuellen Zertifikate und verwendet die neuen CSRs bei der nächsten planmäßigen Erneuerung des jeweiligen Zertifikats. Der alte Schlüssel bleibt erhalten, bis `retrieve` das neue Zertifikat installiert hat; danach wird er gelöscht. `rekey` startet die Laufzeit des Schlüssels neu; `--key-lifetime` setzt eine neue.

**Schlüssellaufzeit:** Jeder Schlüssel wird eine feste Anzahl Monate verwendet: `--key-lifetime` bei seiner Erzeugung, sonst `csr_defaults.key_lifetime_months`, sonst 12 (1-36). Ist sie abgelaufen, erzeugt das nächste `retrieve` einen neuen Schlüssel mit gleichem Namen, Typ und gleicher Laufzeit und sendet neue CSRs für alle Zertifikate, die ihn verwenden. Der Server verwendet sie bei der nächsten planmäßigen Erneuerung des jeweiligen Zertifikats, der Schlüssel wechselt also ohne zusätzliche Ausstellung; bis dahin bleiben alter Schlüssel und altes Zertifikat in Gebrauch. Ein CSR, den der Server nicht angenommen hat, wird beim nächsten `retrieve` erneut gesendet. `request --csr` mit einem abgelaufenen Schlüssel erzeugt ebenfalls zuerst einen neuen.

**Bestehendes Zertifikat umstellen:** `request --csr` für Namen, für die der Client bereits autorisiert ist, behält die Berechtigung und stellt diesen Client auf den CSR-Modus um. Bis das erste Zertifikat im CSR-Modus ausgestellt ist, meldet `retrieve` es als noch nicht verfügbar. Andere Clients desselben Zertifikats sind nicht betroffen.

**Rate Limits:** Let's Encrypt erlaubt 5 Zertifikate für dasselbe Namens-Set pro Woche. Da jeder Client im CSR-Modus sein eigenes Zertifikat erhält, können mehr als 5 Clients für ein Namens-Set nicht alle in derselben Woche ausgestellt werden; `crtrequest.py` protokolliert eine Warnung, wenn so viele Clients im CSR-Modus ein Set teilen.

### 9.16. Geprüfte Installation mit Rücknahme

Mit `--service-check` stellt `retrieve` sicher, dass der Dienst mit dem neuen Zertifikat tatsächlich funktioniert, und kehrt andernfalls zum bisherigen zurück:

```
scs-client retrieve www.example.com --key /etc/nginx/tls/www.key --combined /etc/nginx/tls/www.pem \
    --exec "systemctl reload nginx" --service-check 127.0.0.1:443
scs-client retrieve mail.example.com --all /etc/ssl/mail --exec "systemctl restart postfix dovecot" \
    --service-check 127.0.0.1:25/smtp --service-check 127.0.0.1:465 --service-check 127.0.0.1:143/imap
```

Nur wenn ein neueres Zertifikat abgerufen wurde, und nach den üblichen Prüfungen (Schlüssel passt zum Zertifikat, Kette gültig):

1. **Prüfung vor der Installation:** Jedes `--service-check`-Ziel muss einen TLS-Handshake abschließen (3 Versuche). Gelingt das bei einem nicht, wird nichts geändert und `retrieve` schlägt fehl (Exit `1`). Entfällt, wenn noch keine der Zieldateien existiert.
2. **Sicherung:** Jede zu ersetzende Datei wird nach `<Datei>.sslcrtsrv-bak` kopiert.
3. **Installation:** Die neuen Dateien werden geschrieben und `--exec` läuft.
4. **Prüfung nach der Installation:** Jedes Ziel muss innerhalb von `--service-timeout` Sekunden (Standard 60) genau das neue Zertifikat präsentieren. Danach werden die Sicherungen gelöscht.
5. **Rücknahme**, wenn ein Ziel es nicht präsentiert oder `--exec` fehlschlägt: Die Sicherungen werden zurückgelegt (vorher nicht vorhandene Dateien werden entfernt), `--exec` läuft erneut, und jedes Ziel muss das Zertifikat präsentieren, das es in Schritt 1 präsentiert hat.

`HOST:PORT` verbindet direkt mit TLS; `/smtp`, `/imap`, `/pop3` oder `/ftp` verwendet zuerst STARTTLS. `--service-sni` setzt den im Handshake gesendeten Servernamen (Standard: der erste Name des Zertifikats ohne Wildcard; bei reinen Wildcard-Zertifikaten erforderlich). Das Zertifikat wird exakt verglichen, nicht gegen einen Trust Store geprüft, die Prüfung ist also unabhängig von der CA.

| Exit | Bedeutung | Benachrichtigung |
|---|---|---|
| `0` | Neues Zertifikat installiert und ausgeliefert. | `client_certificate_retrieved` |
| `11` | Neues Zertifikat nicht ausgeliefert; bisherige Dateien wiederhergestellt und wieder ausgeliefert. | `error`, Betreff "new certificate for ... failed the service check - previous certificate restored" |
| `12` | Dienst funktioniert nicht, auch nach Wiederherstellung der bisherigen Dateien (oder es gab keine bisherigen Dateien). | `error`, Betreff "service at ... not working, also after restoring the previous certificate" |

Die Ausgabe des Laufs, mit dem, was jedes Ziel präsentiert hat, bzw. dem Verbindungsfehler, ist der Body der Benachrichtigung. Ein späteres `retrieve` versucht es erneut, da noch das ältere Zertifikat installiert ist - bei einem dauerhaften Problem startet also jeder geplante Lauf den Dienst neu und benachrichtigt erneut. Im CSR-Modus (Abschnitt 9.15) bleibt bei einer Rücknahme der bisherige Schlüssel in Gebrauch.

---
## 10. Benachrichtigungen

Drei separate Tools können eine Benachrichtigung auslösen, und jedes liest dabei seinen eigenen, unabhängig konfigurierten Satz von Notifiern - der Server-Prozess (`server_config.json`, Events `registration`/`certificate_request`/`error`), `crtrequest.py --notify` (ebenfalls `server_config.json`, nur `error`) und `client.py` (*`client_config.json`* - eine völlig andere Datei, typischerweise auf einem ganz anderen Host mit einem ganz anderen Admin - `client_registered`/`client_certificate_requested`/`client_certificate_retrieved`/`client_update_downloaded`/`client_update_installed`/`error`, Abschnitt 10.3.1). Alle drei nutzen exakt denselben zugrunde liegenden Mechanismus und dieselben Notifier-Typen, die in diesem Abschnitt beschrieben werden: Unabhängig davon, welche Konfigurationsdatei im Spiel ist, kann der Admin über einen oder mehrere unabhängig benannte **Notifier** alarmiert werden - E-Mail, ein generischer Webhook (mit eingebauter Unterstützung für Slack/Discord/Telegram/Pushbullet/Simplepush/Bark/Pushcut, Abschnitt 10.2.2) oder ein bestimmter nativ unterstützter Push-Dienst (Pushover, Pushsafer, Gotify, ntfy) - wobei jedes zutreffende **Event** an den bzw. die Notifier geleitet wird, die dafür auslösen sollen.

Die Einrichtung erfolgt größtenteils über Konfigurationsdateien und die CLI: `scs-server init`/`test-notifier` (Abschnitt 6.1) für die Server-Seite, ein einfaches `--notify`-Flag für `crtrequest.py` (Abschnitt 6.5); `client.py` (Abschnitt 6.2) hat überhaupt kein solches Flag - es versucht immer, eine Benachrichtigung zu senden, ausschließlich basierend darauf, was `notifiers`/`notification_routing` in `client_config.json` routen. `admintui` hat überhaupt kein clientseitiges Gegenstück, da es ausschließlich auf dem Server läuft. Der Tab „Notifiers“ von `admintui` (Abschnitt 7.8) ist die serverseitige Oberfläche für all dies - alle Notifier-Typen, das Event-Routing und das Rate Limiting pro Notifier an einer Stelle; der Tab „Config“ (Abschnitt 7.6) enthält überhaupt keine Felder für Benachrichtigungen.

### 10.1. E-Mail-Benachrichtigungen

E-Mail ist lediglich ein weiterer Notifier-`type` (10.2) - `{"type": "email", "notification_recipient": ..., "smtp_host": ..., ...}` - ohne jegliche Sonderbehandlung im Code oder im Konfigurationsschema. Richten Sie ihn genauso ein wie jeden anderen Notifier: `scs-server init --notifier admin-email:email:notification_recipient=admin@example.com,smtp_host=mail.example.com` (Abschnitt 6.1) oder über den Tab „Notifiers“ von `admintui` (Abschnitt 7.8).

| Feld | Standardwert | Hinweise |
|---|---|---|
| `notification_recipient` | *(erforderlich)* | Die Admin-Adresse, die benachrichtigt werden soll. |
| `smtp_host` | *(erforderlich)* | Hostname des SMTP-Servers. |
| `smtp_security` | `starttls` | `none` (reines, unverschlüsseltes SMTP), `starttls` (Upgrade nach dem Verbindungsaufbau - typischerweise Port `587`) oder `ssl` (implizites TLS von Anfang an - typischerweise Port `465`). |
| `smtp_port` | `587` | Wird nur als Fallback verwendet, wenn `smtp_host` gesetzt ist, `smtp_port` jedoch nicht. |
| `smtp_user` / `smtp_password` | *(keiner)* | Wird nur verwendet, wenn der SMTP-Server eine Authentifizierung verlangt - lassen Sie beide bei einem offenen Relay weg. |
| `notification_sender` | `sslcrtsrv@<this host's FQDN>` | Die „From“-Adresse (Absender). |
| *(Sende-Timeout)* | 10 Sekunden | Weder über ein CLI-Flag noch über ein `admintui`-Feld zugänglich - ein Feld `smtp_timeout` kann von Hand zum Notifier hinzugefügt werden, wenn ein langsamerer SMTP-Server mehr Zeit benötigt, aber nichts erzeugt oder bearbeitet es für Sie. |

### 10.2. Mehrere benannte Notifier

Konfiguriert unter einem Schlüssel `notifiers` - eine Zuordnung von einem vom Admin gewählten Namen zu `{"type": ..., ...type-specific fields}`. Dieses Schema ist überall identisch, wo es verwendet wird: `server_config.json` (der Server-Prozess, `crtrequest.py --notify`) oder `client_config.json` (`client.py`, Abschnitt 5.2) - nur die Datei unterscheidet sich, niemals die Struktur (10.2.1 enthält ein ausgearbeitetes `client_config.json`-Beispiel). Ein Notifier vom Typ E-Mail verwendet in beiden Dateien exakt die Feldnamen aus der Tabelle in 10.1.

| Typ | Pflichtfelder | Optionale Felder | Hinweise |
|---|---|---|---|
| `email` | `notification_recipient`, `smtp_host` | `notification_sender`, `smtp_port`, `smtp_security`, `smtp_user`, `smtp_password` | Dieselben Felder/dieselbe Semantik wie in der Tabelle in 10.1. |
| `webhook` | `url` | `method` (Standard `POST`), `headers` (ein Dict - nur per JSON, nicht über `--notifier` setzbar), `auth_header` (ein einzelner String `"Header-Name: value"`, z. B. für einen Bearer-Token), `body_template` (ein Dict - nur per JSON; Abschnitt 10.2.2) | Generischer JSON-POST: standardmäßig `{"event": ..., "subject": ..., "message": ...}` oder eine eigene Struktur über `body_template`. Deckt jeden Dienst ab, dessen gesamte API aus „dieses JSON per POST an eine URL senden“ besteht - siehe 10.2.2 für sieben davon namentlich. |
| `pushover` | `api_token`, `user_key` | `priority`, `sound` | [pushover.net/api](https://pushover.net/api). |
| `pushsafer` | `private_key` | `device`, `icon`, `sound`, `priority` | [pushsafer.com/en/pushapi](https://www.pushsafer.com/en/pushapi) - formularkodiert, nicht JSON, im Gegensatz zu allem anderen hier - der einzige nativ unterstützte Dienst, der tatsächlich einen eigenen Sender benötigte, statt in `webhook` + `body_template` zu passen. |
| `gotify` | `server_url`, `app_token` | `priority` (Standard `5`) | [gotify.net/api-docs](https://gotify.net/api-docs) - ein selbst gehosteter Server. |
| `ntfy` | `topic` | `server_url` (Standard `https://ntfy.sh`), `auth_token`, `priority` | [docs.ntfy.sh/publish](https://docs.ntfy.sh/publish/). |

Fügen Sie einen Notifier mit `scs-server init --notifier NAME:TYPE:key=value[,key=value...]` hinzu oder aktualisieren Sie ihn (wiederholbar - jeder Aufruf führt ein Upsert nur für den jeweils benannten Eintrag durch, bestehende Einträge bleiben unberührt, nach demselben Muster wie `--client-package`, Abschnitt 6.1):

```
sudo scs-server init --notifier ops-pushover:pushover:api_token=<token>,user_key=<key>
sudo scs-server init --notifier ops-pushsafer:pushsafer:private_key=<key>
sudo scs-server init --notifier ops-gotify:gotify:server_url=https://gotify.example.com,app_token=<token>
```

Die Dicts `headers`/`body_template` eines `webhook`-Notifiers lassen sich mit dieser flachen CLI-Kurzschreibweise nicht ausdrücken (nur das Komfortfeld `auth_header` mit einem einzelnen String) - bearbeiten Sie `server_config.json` direkt für alles, was eines von beiden verwendet (was laut 10.2.2 auf die meisten der von `webhook` abgedeckten Dienste zutrifft).

Ein Notifier, der konfiguriert, aber an nichts geroutet ist (siehe 10.3), bewirkt nichts - er löst schlicht nie aus.

#### 10.2.1. Beispiel: Je ein Notifier pro Typ

Die exakte Struktur des Schlüssels `notifiers` in `server_config.json`, die alle nativ unterstützten Typen auf einmal zeigt (eine reale Konfiguration hätte typischerweise weit weniger):

```json
{
  "notifiers": {
    "admin-email": {
      "type": "email",
      "notification_recipient": "admin@example.com",
      "notification_sender": "sslcrtsrv@example.com",
      "smtp_host": "mail.example.com",
      "smtp_port": 587,
      "smtp_security": "starttls",
      "smtp_user": "sslcrtsrv-notify@example.com",
      "smtp_password": "hunter2"
    },
    "generic-hook": {
      "type": "webhook",
      "url": "https://example.com/hooks/sslcrtsrv",
      "method": "POST",
      "auth_header": "Authorization: Bearer xyz123",
      "headers": {
        "X-Extra-Header": "some-value"
      }
    },
    "ops-pushover": {
      "type": "pushover",
      "api_token": "azGDORePK8gMaC0QOYAMyEEuzJnyUi",
      "user_key": "uQiRzpo4DXghDmr9QzzfQu27cmVRsG",
      "priority": 1,
      "sound": "siren"
    },
    "ops-pushsafer": {
      "type": "pushsafer",
      "private_key": "ZDp5xY3vQeRt7uKq",
      "device": "a",
      "sound": "2",
      "priority": 1
    },
    "ops-gotify": {
      "type": "gotify",
      "server_url": "https://gotify.example.com",
      "app_token": "AQZ8vPh.KRvIw3q",
      "priority": 5
    },
    "ops-ntfy": {
      "type": "ntfy",
      "server_url": "https://ntfy.sh",
      "topic": "sslcrtsrv-alerts-a1b2c3",
      "auth_token": "tk_AgQdq7mVBoFEGH",
      "priority": 4
    }
  },
  "notification_routing": {
    "registration": ["admin-email", "ops-pushover"],
    "certificate_request": ["admin-email"],
    "error": ["admin-email", "ops-gotify", "ops-ntfy"]
  }
}
```

Hinweise zu den Feldern, die am häufigsten einer Erklärung bedürfen:

- **`admin-email`**: `notification_sender`/`smtp_port`/`smtp_security`/`smtp_user`/`smtp_password` sind alle optional (die Tabelle in 10.1 nennt ihre Standardwerte) - ein minimaler Eintrag benötigt nur `type`, `notification_recipient` und `smtp_host`.
- **`generic-hook`**: `method`, `auth_header` und `headers` sind alle optional - ein minimaler Eintrag benötigt nur `type` und `url` und erzeugt einen einfachen, nicht authentifizierten `POST` von `{"event", "subject", "message"}` als JSON. `auth_header` und `headers` können beide gleichzeitig gesetzt werden (wie oben) - `auth_header` ist lediglich eine Komfortfunktion für den häufigsten Einzelfall (ein Auth-Header) und wird mit dem zusammengeführt, was `headers` bereits enthält.
- **`ops-pushover`**: [pushover.net](https://pushover.net/) vergibt `api_token` pro registrierter *Anwendung* und `user_key` pro *Benutzer/Gerätegruppe* - beide sind erforderlich. `priority`/`sound` sind optional (bei Weglassen gelten die Standardwerte von Pushover); `priority: 1` bedeutet hier laut Pushovers eigener API „hohe Priorität“.
- **`ops-pushsafer`**: [pushsafer.com](https://www.pushsafer.com/) vergibt einen `private_key` (oder einen auf weniger Geräte beschränkten „Alias-Key“) - das einzige Pflichtfeld. `device`/`icon`/`sound`/`priority` sind alle optional (bei Weglassen gelten die Standardwerte von Pushsafer - ist `device` nicht gesetzt, werden alle Geräte des Accounts erreicht).
- **`ops-gotify`**: `server_url` ist Ihr eigener [Gotify](https://gotify.net/)-Server (Gotify wird immer selbst gehostet, im Gegensatz zu den oben genannten öffentlichen Cloud-Diensten von Pushover/Pushsafer/ntfy), `app_token` stammt von der Admin-Seite „Apps“ dieses Servers. `priority` ist optional (hier mit dem Standardwert `5` gezeigt).
- **`ops-ntfy`**: `topic` ist das einzige Pflichtfeld - [ntfy.sh](https://ntfy.sh/) benötigt für seine öffentliche Instanz überhaupt keinen Account, ein Topic-Name ist das gesamte „Abonnement“. `server_url` verweist bei Weglassen auf die öffentliche Instanz (`https://ntfy.sh`) - setzen Sie es, um stattdessen auf einen selbst gehosteten ntfy-Server zu verweisen. `auth_token`/`priority` sind optional und nur sinnvoll, wenn das Topic bzw. der Server tatsächlich eine Authentifizierung erzwingt oder die Prioritätsstufen von ntfy (`1`-`5`) unterstützt.

**Die `client_config.json` von `client.py`** verwendet exakt dasselbe Schema `notifiers`/`notification_routing` (Abschnitt 10.3.1) - nur die Datei unterscheidet sich, nicht die Struktur. Ein Client, der nur `error`-Benachrichtigungen erhalten möchte (das einzige Event, das für ihn gilt), kann die Schlüssel `registration`/`certificate_request` komplett weglassen:

```json
{
  "notifiers": {
    "ops-ntfy": {"type": "ntfy", "topic": "client-host-alerts-x7y8z9"}
  },
  "notification_routing": {
    "error": ["ops-ntfy"]
  }
}
```

#### 10.2.2. Beispiel: Slack, Discord, Telegram und weitere über `webhook`

Mehrere populäre Dienste erweisen sich bei näherer Betrachtung ihrer tatsächlichen API-Dokumentation als bloßes „ein kleines JSON-Objekt per POST an eine URL senden“ - nicht verschieden genug voneinander oder vom generischen Fall, um jeweils einen eigenen Typ zu rechtfertigen. Für diese ersetzt das Feld `body_template` von `webhook` (ein Dict, nur per JSON - nicht über `--notifier` setzbar) den Standard-Payload `{"event", "subject", "message"}` durch einen eigenen Payload Ihrer Wahl: Jeder String-Wert darin darf die Platzhalter `{{event}}`, `{{subject}}` und `{{message}}` enthalten, die ersetzt werden, bevor das Ganze zu JSON serialisiert wird. Die doppelten geschweiften Klammern sind beabsichtigt - sie können nicht mit der JSON-eigenen Objektsyntax mit einfachen geschweiften Klammern kollidieren, sodass in einem Template nie etwas maskiert werden muss. Die Ersetzung erfolgt auf der zugrunde liegenden Dict-/Listen-*Struktur*, nicht auf bereits serialisiertem Text, sodass ein Subject bzw. eine Message mit Anführungszeichen, Zeilenumbrüchen oder Backslashes beim tatsächlichen Versand dennoch korrekt maskiert ist - kein kaputtes JSON, unabhängig davon, was eine Client-ID oder Fehlermeldung zufällig enthält.

Alles Folgende ist eine reale, verifizierte Struktur für die tatsächliche API des jeweiligen Dienstes (Endpunkt, Authentifizierungsmechanismus, erforderliche JSON-Felder) - keine Vermutung:

**Slack** ([Incoming Webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)) - die Webhook-URL, die Slack Ihnen gibt, *ist* der gesamte Authentifizierungsmechanismus, daher wird kein `auth_header` benötigt:

```json
"ops-slack": {
  "type": "webhook",
  "url": "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
  "body_template": {"text": "*{{subject}}*\n{{message}}"}
}
```

**Discord** ([Webhook Resource](https://docs.discord.com/developers/resources/webhook)) - dasselbe Muster wie bei Slack, die URL allein authentifiziert:

```json
"ops-discord": {
  "type": "webhook",
  "url": "https://discord.com/api/webhooks/123456789012345678/xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "body_template": {"content": "**{{subject}}**\n{{message}}"}
}
```

**Telegram** ([Bot API `sendMessage`](https://core.telegram.org/bots/api#sendmessage)) - der Bot-Token steht direkt im URL-Pfad (erhältlich über [@BotFather](https://t.me/BotFather)); `chat_id` ist der Chat bzw. Kanal oder die Gruppe, zu dem/der der Bot hinzugefügt wurde (numerische ID oder `@channelusername` für einen öffentlichen Kanal):

```json
"ops-telegram": {
  "type": "webhook",
  "url": "https://api.telegram.org/bot123456789:AAExampleTokenExampleTokenExample/sendMessage",
  "body_template": {"chat_id": "987654321", "text": "{{subject}}: {{message}}"}
}
```

**Pushbullet** ([API-Dokumentation](https://docs.pushbullet.com/#create-push)) - benötigt ein fest im Template gesetztes `type: "note"` (ein Pflichtfeld von Pushbullet selbst, nicht dieses Projekts) sowie den Access-Token des Accounts als Header:

```json
"ops-pushbullet": {
  "type": "webhook",
  "url": "https://api.pushbullet.com/v2/pushes",
  "auth_header": "Access-Token: o.ExampleAccessTokenExampleToken12",
  "body_template": {"type": "note", "title": "{{subject}}", "body": "{{message}}"}
}
```

**Simplepush** ([API-Dokumentation](https://simplepush.io/api)) - `key` ist der sechsstellige Code, der beim ersten Öffnen der App angezeigt wird, kein Account bzw. keine Registrierung nötig:

```json
"ops-simplepush": {
  "type": "webhook",
  "url": "https://api.simplepush.io/send",
  "body_template": {"key": "HuxgBB", "title": "{{subject}}", "msg": "{{message}}"}
}
```

**Bark** ([Finb/Bark](https://github.com/Finb/Bark)) - `device_key` stammt aus der Bark-App auf dem iOS-Zielgerät; `server_url` verweist hier standardmäßig auf die öffentliche Instanz `api.day.app`, die auch die App selbst verwendet, oder Sie lassen es auf einen selbst gehosteten `bark-server` verweisen:

```json
"ops-bark": {
  "type": "webhook",
  "url": "https://api.day.app/push",
  "body_template": {"title": "{{subject}}", "body": "{{message}}", "device_key": "ExampleDeviceKey1234567890"}
}
```

**Pushcut** ([Web API](https://www.pushcut.io/webapi)) - der *Name* der Benachrichtigung (vorab in der Pushcut-App angelegt) ist Teil der URL, nicht des Bodys; `title`/`text` überschreiben für diesen einen Versand den in dieser Benachrichtigung konfigurierten Inhalt:

```json
"ops-pushcut": {
  "type": "webhook",
  "url": "https://api.pushcut.io/v1/notifications/ServerAlert",
  "auth_header": "API-Key: ExamplePushcutApiKey123",
  "body_template": {"title": "{{subject}}", "text": "{{message}}"}
}
```

### 10.3. Event-Routing

Ein Schlüssel `notification_routing` ordnet jedem Event die Liste der Notifier-Namen zu, die dafür ausgelöst werden sollen: `{"registration": [...], "certificate_request": [...], "error": [...]}` - dasselbe Schema in `server_config.json` und `client_config.json` (der Hinweis aus 10.2 gilt auch hier), wobei `client_config.json` statt `registration`/`certificate_request` eigene, Client-spezifische Event-Namen verwendet (siehe die Tabelle zu `client.py` in Abschnitt 6.2 sowie den Punkt zu `error` weiter unten). In `server_config.json` setzen Sie es über `scs-server init --notify-on EVENT:NAME[,NAME...]` (mehrfach angebbar - jeder Aufruf ersetzt nur das Routing dieses einen Events, andere Events bleiben unverändert); für `client_config.json` gibt es kein entsprechendes CLI-Flag (Abschnitt 5.2) - bearbeiten Sie die Datei direkt von Hand.

```
sudo scs-server init --notify-on registration:ops-pushover,ops-gotify --notify-on error:ops-gotify
```

- **`registration`** - ein neuer Client hat sich registriert und wartet auf Bestätigung (Abschnitt 2.4.1 in `TECHNICAL_REFERENCE.de.md`). Wird aus einem Hintergrund-Thread innerhalb von `handle_registration()` ausgelöst, und zwar gezielt so, dass ein langsamer oder nicht erreichbarer Notifier die Registrierungsantwort an den Client niemals verzögern kann - bevor überhaupt ein Notifier angesprochen wird, ist der Client bereits dauerhaft gespeichert und hat die Bestätigung der erfolgreichen Registrierung erhalten. Enthält die Client-ID und den Fingerprint ihres öffentlichen Schlüssels sowie die Erinnerung, diesen Fingerprint vor der Bestätigung über einen separaten Kanal zu verifizieren (Abschnitt 2.3.4 in `TECHNICAL_REFERENCE.de.md`). Ein neuer **ACME-Account**, der sich über `scs-acme-server` selbst registriert (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md` / Abschnitt 9.10), löst dasselbe Event aus, und zwar aus dem eigenen Prozess von `scs-acme-server` (der dieselben `notifiers`/`notification_routing` aus `server_config.json` liest) - die Nachricht enthält dann stattdessen den JWK-Thumbprint des Accounts nach RFC 7638 und verweist auf `cltmanager.py acme_confirm` statt auf `confirm`.
- **`certificate_request`** - ein bestätigter Client hat ein neues Zertifikat angefordert (`request_type=certificates`, Abschnitt 2.2.3/2.4.2 in `TECHNICAL_REFERENCE.de.md`) - mit derselben Begründung für den Hintergrund-Thread wie bei `registration`. Enthält die Client-ID, die angeforderten FQDNs und den `cltmanager.py assign`-Befehl zur Freigabe.
- **`error`** - ein echtes betriebliches Problem, aus drei voneinander unabhängigen Quellen, die sich diesen einen Event-/Routing-*Mechanismus* teilen (jede wird dennoch separat konfiguriert - siehe den Hinweis unten):
  - Der dauerhaft laufende Server-Prozess: Sein Identitäts-Schlüsselpaar konnte nicht aus der Konfiguration geladen werden, der Listening-Socket konnte nicht gebunden werden, `accept()` darauf schlägt wiederholt fehl (z. B. bei erschöpften File-Deskriptoren - wiederholte Benachrichtigungen für genau diese Situation werden 5 Minuten lang unterdrückt, damit ein andauerndes Problem nicht zu einer Nachricht pro fehlgeschlagenem Schleifendurchlauf führt), der Watcher für die Konfigurationsdatei konnte nicht gestartet werden, oder der Server-Prozess steht wegen einer unbehandelten Exception kurz vor dem Beenden. **Bewusst nicht an Fehler einzelner Client-Requests gekoppelt** (eine fehlerhafte Nachricht eines Clients, eine fehlgeschlagene Zertifikatssuche, ...) - nur serverweite Zustände, damit routinemäßige, erwartbare Fehler (ein Portscan, ein unzuverlässiger Client) keine Flut von Benachrichtigungen auslösen.
  - `crtrequest.py`, aber **nur bei Aufruf mit `--notify`** (Abschnitt 6.5) - ein separates, bewusstes Opt-in zusätzlich zum Routing von `error` an mindestens einen Notifier, da `crtrequest.py` ein kurzlebiges Skript ist, das entweder interaktiv bzw. über `admintui` läuft (wo Fehler ohnehin direkt sichtbar sind, eine Benachrichtigung also redundant wäre) oder unbeaufsichtigt per Cron (wo erst `--notify` sie überhaupt sichtbar macht). Eine Benachrichtigung pro Lauf, die alle während dieses Laufs geloggten Fehler zusammenfasst - nicht pro Zertifikat, sodass ein Lauf über viele Zertifikate, die alle aus demselben Grund fehlschlagen (z. B. weil der DNS-Provider ausgefallen ist), trotzdem genau eine Nachricht erzeugt.
  - `client.py`, bedingungslos, für jedes Subcommand außer `init` (Abschnitt 6.2) - dasselbe Verhalten mit einer Benachrichtigung pro Lauf wie bei `crtrequest.py`, jedoch mit einer **vollständig separaten Notifier-/Routing-Konfiguration**: `client.py` liest `notifiers`/`notification_routing` aus *`client_config.json`*, nicht aus `server_config.json` - Client und Server laufen oft auf völlig unterschiedlichen Hosts mit unterschiedlichen Administratoren, daher gibt es keine gemeinsame Konfiguration, über die geroutet werden könnte, selbst wenn beide zufällig auf derselben Maschine laufen.

  **Niemals standardmäßig aktiviert** - `error` wird nirgendwohin geroutet, solange es hier nicht explizit gesetzt ist (und speziell bei `crtrequest.py` erst dann, wenn zusätzlich `--notify` zum jeweiligen Aufruf hinzugefügt wird; `client.py` hat kein solches Flag - dort ist es bedingungslos und hängt nur davon ab, ob tatsächlich etwas geroutet ist).

Eine Route, die einen unbekannten Notifier oder einen Notifier mit unbekanntem `type` nennt, wird mit einer Warnung auf der Konsole bzw. im Log desjenigen Prozesses (Server, `crtrequest.py` oder `client.py`) übersprungen, der sie ausgewertet hat - sie löst niemals eine Exception aus und verhindert nicht, dass andere konfigurierte Notifier ausgelöst werden.

Jeder Zustellversuch erfolgt nach dem Best-Effort-Prinzip: Ein Fehler (nicht erreichbarer Dienst, ungültiges Token, Timeout, DNS-Fehler, ...) wird ausschließlich auf stdout des auslösenden Prozesses geloggt (beim Server unter `systemd` über `journalctl -u sslcrtsrv-server` sichtbar, Abschnitt 4.4) und niemals an die Person oder den Prozess zurückgemeldet, die bzw. der die auslösende Aktion ausgeführt hat.

### 10.3.1. `client.py`: Wie Benachrichtigungen erfasst werden

Anders als der Server-Prozess und `crtrequest.py` (die beide bereits Pythons `logging`-Modul verwenden, sodass sich eine Zusammenfassung durch Anhängen eines temporären Handlers erstellen lässt, der Log-Records sammelt) schreibt `client.py` durchgängig direkt auf stdout. Jedes Subcommand außer `init` ist daher in ein „Tee“ eingehüllt, das alle Ausgaben dupliziert: einerseits auf die echte Konsole (sodass ein interaktiver Lauf bzw. ein Lauf im Vordergrund - oder eine von Cron in eine Log-Datei umgeleitete Ausgabe - weiterhin alles live sieht, genau wie bei einem Lauf ohne diese Hülle), andererseits in einen Puffer im Arbeitsspeicher, der als Body der gegebenenfalls versendeten Benachrichtigung dient:

- Wenn der Exit-Code des Subcommands einen echten Fehler anzeigt, wird das generische Event `error` mit diesem Puffer als Body ausgelöst. Der Exit-Code `10` von `retrieve` ("certificate not replaced, nothing to do" - Abschnitt 2.4.4 in `TECHNICAL_REFERENCE.de.md`) ist hier ausdrücklich von „echter Fehler“ ausgenommen, wie überall sonst, wo dieser Exit-Code in diesem Handbuch vorkommt - nur `0` und `10` gelten nicht als Fehler.
- Andernfalls, wenn das Subcommand eines der benannten Erfolgs-Events aus der Tabelle in Abschnitt 6.2 meldet (z. B. `client_certificate_retrieved` für ein `retrieve`, das tatsächlich eine Datei ersetzt hat, oder `client_update_installed` für ein `update`, das tatsächlich seinen Installationsbefehl ausgeführt hat), wird dieses Event mit derselben erfassten Ausgabe als Body ausgelöst.
- Andernfalls (Erfolg eines rein lesenden Befehls, Exit-Code `10` von `retrieve` oder das Ergebnis "already up to date" von `update`) - wird überhaupt nichts gesendet.

In jedem Fall hängt die tatsächliche Zustellung weiterhin ausschließlich davon ab, ob die eigenen `notifiers`/`notification_routing` in `client_config.json` das jeweilige Event an mindestens einen Notifier routen (Abschnitt 5.2) - es gibt kein Flag, um dieses Verhalten ein- oder auszuschalten, nur das zu konfigurierende Routing.

Eine bekannte Lücke in der Vollständigkeit: Erfasst wird nur, was der eigene Python-Code von `client.py` ausgibt - wenn `retrieve --exec <command>` einen Subprozess startet, der direkt auf sein geerbtes stdout schreibt, erreicht diese Ausgabe zwar weiterhin die echte Konsole bzw. das Log (es geht nichts verloren), ist aber nicht im Body der Benachrichtigung enthalten, da der Subprozess von `--exec` direkt in File-Deskriptor 1 schreibt, statt über etwas zu gehen, das `client.py` auf Python-Ebene abfangen kann.

### 10.4. Einen Notifier testen

```
scs-server test-notifier --notifier-name <name>
```

Sendet eine echte Testnachricht über den genannten Notifier und verwendet dabei den aktuell in `server_config.json` gespeicherten Stand (anders als der Button „Test“ im Notifiers-Tab von `admintui` in 10.5 liest dieser Befehl immer von der Festplatte, nicht aus einer laufenden Bearbeitung). Beendet sich bei Erfolg mit `0`, andernfalls mit `1` (einschließlich "no such notifier configured").

**Für `client.py` gibt es kein Gegenstück.** Ein Notifier in `client_config.json` (Abschnitt 5.2) lässt sich nur testen, indem der Benachrichtigungspfad von `client.py` tatsächlich ausgelöst wird - z. B. indem Sie ein beliebiges Subcommand mit einer absichtlich falschen `--config` bzw. Serveradresse ausführen (um `error` auszulösen) oder ein echtes `retrieve`/`update`, das tatsächlich etwas ändert (um das passende Erfolgs-Event auszulösen) - und anschließend prüfen, ob der konfigurierte Notifier die Nachricht tatsächlich erhalten hat.

### 10.5. Test-Button im Notifiers-Tab von admintui

Der Notifiers-Tab von `admintui` (Abschnitt 7.8) bietet im Formular zum Hinzufügen/Bearbeiten einen Button „Test“, der eine echte Testnachricht mit dem aktuellen Inhalt des *Formulars* sendet - **nicht unbedingt mit dem, was bereits in `server_config.json` gespeichert ist** -, sodass sich eine neue Einstellung (z. B. ein SMTP-Passwort oder ein Pushover-Token) prüfen lässt, bevor Sie sie mit „Save“ übernehmen. Der Test läuft in einem Worker-Thread im Hintergrund, damit der Netzwerkaufruf (SMTP bzw. ein HTTP-Request bei allen anderen Typen) das Dashboard nie einfriert, und meldet Erfolg oder Fehlschlag als Toast-Benachrichtigung. Er funktioniert für jeden Notifier-Typ identisch - es ist dieselbe Funktion `send_test_notification_for()`, die auch `test-notifier` (10.4) verwendet.

### 10.6. Logging

Ein separater, ergänzender Mechanismus zu allem anderen in diesem Abschnitt - keine Event-gesteuerten Admin-Warnungen, sondern gewöhnliches betriebliches Logging (Verbindungen, Registrierungen, Admin-Aktionen, Fehler). **Alle Tools** dieses Projekts teilen sich ein gemeinsames Setup (`setup_tool_logging()` aus `common/logging_utils.py`) und dieselben drei möglichen Ziele.

**Konsole** - immer aktiv, für jedes Tool, das eine hat (die Textual-Oberfläche von `admintui` ist die einzige Ausnahme - siehe unten): `2026-01-01 12:00:00 - INFO - ...`, für die beiden dauerhaft laufenden Server-Prozesse unter `systemd` über `journalctl -u sslcrtsrv-server`/`sslcrtsrv-acme-server` sichtbar (Abschnitt 4.4).

**Eine lokale, rotierende Log-Datei** - standardmäßig für jedes Tool aktiv, eine Datei pro Tool unter `log_dir` (`server_config.json`, Abschnitt 5.1 - Standard `/opt/sslcrtsrv/logs/`, z. B. `crtrequest.log`, `cltmanager.log`, `acme_server.log`), begrenzt auf `log_max_bytes` (Standard 10 MiB), wobei `log_backup_count` (Standard 5) rotierte Sicherungen aufbewahrt werden. Setzen Sie `log_dir` auf `""` oder `false`, um das Logging in Dateien vollständig zu deaktivieren, ohne Konsole/Syslog zu beeinflussen. Ein Verzeichnis, das nicht angelegt oder beschrieben werden kann (Berechtigungsprobleme, z. B. bei einer nicht standardmäßigen Installation), führt lediglich zu einer Warnung und zu Logging nur auf Konsole/Syslog, niemals zu einem harten Fehler. Eine absolute, konfigurierbare, rotierte Datei pro Tool - unabhängig davon, aus welchem Verzeichnis ein Cronjob, die Subprozess-Brücke von `admintui` oder ein manueller Aufruf in der Shell gestartet wurde.

**Syslog** - optional, über `syslog_host`/`syslog_port`/`syslog_facility` in `server_config.json`: Standardmäßig (kein `syslog_host` gesetzt) wird an den **lokalen Syslog-Daemon** über den üblichen Unix-Domain-Socket `/dev/log` geloggt; setzen Sie `syslog_host` (oder `--syslog-host` bei `scs-server init`, Abschnitt 6.1 - nur server.py/scs-acme-server), um stattdessen an einen **entfernten** Syslog-Server zu loggen; in diesem Fall gilt `syslog_port`/`--syslog-port` (Standard `514`). `syslog_facility`/`--syslog-facility` (Standard `daemon`) gilt in beiden Fällen - zulässig sind alle Facility-Namen von Pythons `logging.handlers.SysLogHandler` (`daemon`, `local0` bis `local7`, `user`, `mail`, `cron`, ...); ein unbekannter Name fällt mit einer einmaligen Warnung auf `daemon` zurück. Ist das konfigurierte Ziel nicht erreichbar - kein lokaler Syslog-Daemon aktiv (häufig in minimalen Containern) oder ein entfernter Hostname, der sich nicht auflösen lässt -, loggt das Tool eine Warnung und fährt nur mit Ausgabe auf Konsole/Datei fort, statt wegen eines Logging-Problems nicht zu starten. Die entfernte Zustellung erfolgt per UDP, wie bei traditionellem Syslog - „erreichbar“ bedeutet hier nur, dass der Hostname aufgelöst wurde, nicht dass auf diesem Port tatsächlich etwas lauscht; ein entfernter Syslog-Server, der ausgefallen oder falsch konfiguriert ist, schlägt auf Paketebene stillschweigend fehl, wie bei jedem anderen UDP-basierten Syslog-Client. Syslog-Nachrichten tragen vor Level und Nachricht ein Präfix `sslcrtsrv-<tool>[<pid>]:` (z. B. `sslcrtsrv-acme_server[1234]: INFO ...`), das angibt, welches Tool die Nachricht geloggt hat - Pythons `SysLogHandler` fügt dies, anders als der „ident“-Parameter von `openlog()` in der C-API `syslog()`, nicht selbst hinzu, daher wird es hier explizit mit derselben Wirkung ergänzt; die Konsolen-/Dateikopie derselben Nachrichten erhält stattdessen einen Zeitstempel, da Syslog selbst Einträge bereits beim Eingang mit Zeitstempel versieht.

**`admintui` ist das einzige Tool, das nie auf die Konsole loggt** - die Textual-Oberfläche belegt das Terminal, und ein versehentlicher Schreibvorgang eines Log-Records auf stdout würde die Anzeige genauso zerstören wie ein versehentliches `print()` (Hinweis zu `util/capture.py` in Abschnitt 7). Logging in Datei/Syslog erfolgt dennoch ganz normal; dadurch erhält eine *aus der TUI heraus* ausgeführte Admin-Aktion (assign/revoke/confirm usw., über genau dieselben zugrunde liegenden Funktionen, die auch die CLI-Tools aufrufen) denselben dauerhaften Audit-Trail, den ein CLI-Aufruf desselben Befehls ohnehin hat.

Das Setup erfolgt einmal pro Prozess, sobald die jeweilige Konfiguration des Tools verfügbar ist - bei den beiden Servern innerhalb ihres eigenen Starts (`Server.__init__()`/`AcmeServer.__init__()`); bei `crtrequest.py`/`cltmanager.py`/`crtmanager.py`/`dbmigrate.py`/`admintui` nahe am Anfang der jeweiligen `main()`. Eine Konfigurationsdatei, die sich überhaupt nicht laden lässt (nicht lesbar, ungültiges JSON), liefert keine Logging-Einstellungen, daher ist genau dieser eine Startfehler nur auf der Konsole sichtbar (bzw. bei `admintui` über die ausgegebene Startfehlermeldung hinaus gar nicht) - alle anderen Fehler unabhängig davon, ob diese Konfiguration geladen wurde oder nicht.

### 10.7. Rate Limiting für Benachrichtigungen

Begrenzt, wie viele Benachrichtigungen ein einzelner *Notifier* (nach Name) innerhalb eines Zeitfensters tatsächlich senden darf, sodass eine Häufung auslösender Events - viele Registrierungen oder Zertifikats-Requests in kurzer Zeit oder eine tatsächlich wiederkehrende `error`-Situation, die nicht bereits durch den separaten 5-minütigen Cooldown pro `error_key` aus Abschnitt 10.3 abgedeckt ist (der nur Wiederholungen *desselben* Fehlers unterdrückt, nicht das Gesamtvolumen) - das Ziel eines Notifiers nicht überfluten kann: ein Postfach, ein Telefon, eine kostenpflichtige Push-API mit eigenem Kontingent. Dies ist ein eigenständiger, von diesem Cooldown pro `error_key` unabhängiger Mechanismus; beide können auf dieselbe `error`-Benachrichtigung zutreffen.

Konfiguriert über zwei optionale Schlüssel in `server_config.json`/`client_config.json`:

| Feld | Typ | Standard | Hinweise |
|---|---|---|---|
| `notification_rate_limit` | object | `{"max_notifications": 10, "window_seconds": 300}` | Der globale Standard, der für jeden Notifier gilt, für den unten keine spezifischere Überschreibung existiert. `--notification-rate-limit`/`--notification-rate-limit-window` (Abschnitt 6.1). |
| `notification_rate_limits` | object | *(fehlt, wenn nichts konfiguriert ist)* | `name -> {"max_notifications": N, "window_seconds": W}` - eine Überschreibung pro Notifier-Name (nicht pro Typ oder Event, da die tatsächlich begrenzte Ressource ein bestimmter Account bzw. Endpunkt ist - zwei verschiedene Pushover-Notifier können zwei unterschiedliche Limits haben). Jedes der beiden Felder kann einzeln angegeben werden; das jeweils andere fällt weiterhin auf den obigen *globalen* Standard zurück, nicht auf den fest codierten Standard dieses Moduls, sodass ein angepasstes globales Fenster von jeder Überschreibung berücksichtigt wird, die kein eigenes setzt. `--notification-rate-limit-for` (Abschnitt 6.1, mehrfach angebbar, legt eine benannte Überschreibung an oder aktualisiert sie). |

Das Fenster ist ein festes Fenster pro Notifier, kein gleitendes: Die erste Benachrichtigung, nachdem ein Notifier ruhig war (oder gerade erst angelegt wurde), startet ein neues Fenster: `window_seconds` später wird der Zähler auf null zurückgesetzt, unabhängig davon, wie viele Benachrichtigungen dazwischen eingegangen sind. Innerhalb eines Fensters erhält die `max_notifications`-te tatsächlich gesendete Benachrichtigung einen zusätzlichen Absatz am Ende ihres Bodys:

> Note: notifier 'NAME' has reached its notification rate limit for the current window - additional notifications may be waiting and will be suppressed until the window resets.

Jede weitere Benachrichtigung wird bis zum Zurücksetzen des Fensters vollständig unterdrückt (weder gesendet noch zur späteren Zustellung vorgemerkt) - für jeden unterdrückten Versuch wird lediglich eine einzeilige Warnung auf der Konsole bzw. im Log des Servers ausgegeben. Wird `max_notifications` auf `0` oder weniger gesetzt - global oder über `notification_rate_limits` für einen bestimmten Notifier -, ist die Begrenzung für den jeweiligen Geltungsbereich vollständig deaktiviert.

**Geltungsbereich**: Dies ist ein rein im Arbeitsspeicher gehaltener Zustand pro Prozess, genau wie der Cooldown pro `error_key` aus Abschnitt 10.3 - sinnvoll für den dauerhaft laufenden Server-Prozess (der über seine Laufzeit viele Benachrichtigungen ansammeln kann), aber nicht über getrennte Aufrufe von `crtrequest.py --notify`/`client.py` hinweg, die jeweils als neuer Prozess mit leeren Zählern starten. Für genau diese beiden Aufrufer ist das in der Praxis keine Lücke, da jeder ohnehin höchstens eine Benachrichtigung pro Lauf sendet (Abschnitt 10.3), unabhängig von dieser Funktion.

#### 10.7.1. Beispiel

```json
{
  "notification_rate_limit": {"max_notifications": 10, "window_seconds": 300},
  "notification_rate_limits": {
    "ops-pushover": {"max_notifications": 2, "window_seconds": 600},
    "admin-email": {"max_notifications": 0}
  }
}
```

Jeder Notifier ist standardmäßig auf höchstens 10 Benachrichtigungen pro 5 Minuten begrenzt, außer `ops-pushover` (höchstens 2 pro 10 Minuten - ein strengeres Limit, z. B. für eine kostenpflichtige API mit eigenem Kontingent) und `admin-email` (unbegrenzt - E-Mail ist günstig, und ein Administrator möchte womöglich jede einzelne erhalten).

---

## 11. Troubleshooting

### 11.1. Häufige Fehlermeldungen

Exakter Wortlaut aus dem tatsächlichen Quellcode - nützlich zum Durchsuchen von Logs mit grep.

| Meldung | Wo | Bedeutung / Abhilfe |
|---|---|---|
| `Configuration file <path> not found. Please run 'init' command first.` | `server.py`, `client.py` | Der Pfad aus `--config` existiert noch nicht. Führen Sie vor allem anderen das `init` des jeweiligen Tools aus (Abschnitt 6.1/6.2). |
| `Warning: no 'registration_secret' set in server_config.json - client registration will be refused...` | `server.py`, beim Start | `server_config.json` stammt aus der Zeit vor der Registration-Secret-Funktion oder wurde von Hand ohne ein solches bearbeitet. Führen Sie `scs-server init --registration-secret <secret>` aus (Abschnitt 9.5). |
| `Registration is not enabled on this server` | Server, an einen sich registrierenden Client | Dieselbe Ursache wie oben, aus Sicht des Clients. |
| `Invalid registration credentials` | Server, an einen sich registrierenden Client | Bewusst *dieselbe* Meldung für jeden einzelnen Fehlerfall - fehlende Felder, ein Zeitstempel außerhalb des akzeptierten Fensters, ein ungültiger Nachweis oder eine wiederverwendete Nonce (Abschnitt 2.3.4 in `TECHNICAL_REFERENCE.de.md`) -, damit ein potenzieller Angreifer nicht erkennen kann, welche Prüfung fehlgeschlagen ist. Prüfen Sie, ob das `registration_secret` des Clients tatsächlich mit dem des Servers übereinstimmt und ob die Uhren von Client und Server nicht weit auseinanderliegen. |
| `Client already registered` | Server, an einen sich registrierenden Client | Für diese `client_id` ist bereits ein öffentlicher Schlüssel hinterlegt. Wählen Sie eine andere `--client-id` oder lösen Sie den Konflikt zuerst auf dem Server (`cltmanager.py delete`, Abschnitt 9.8). |
| `Client not registered` / `Client must be confirmed to ...` / `Access denied: Client does not have permission for this certificate` | Server, an jeden Request nach der Registrierung | Die drei Ebenen der Zugriffskontrolle in Reihenfolge (Abschnitt 2.4 in `TECHNICAL_REFERENCE.de.md`): überhaupt nicht registriert; registriert, aber nicht bestätigt (`cltmanager.py confirm`, Abschnitt 9.1); bestätigt, aber für genau diese FQDN-Menge nicht berechtigt - bewusst dieselbe Meldung, ob die Berechtigung nie erteilt, widerrufen wurde oder einfach ihr eigenes `permission_valid_until` überschritten hat (Abschnitt 3.3 in `TECHNICAL_REFERENCE.de.md`), um dem anfragenden Client keine zusätzlichen Zustandsinformationen preiszugeben. Den tatsächlichen Grund finden Sie über `cltmanager.py list <client-id>` bzw. die Berechtigungstabelle in `admintui` (`cltmanager.py assign`/`set_expiry`, Abschnitt 9.2). |
| `Could not load DB encryption public/private key from <path>: ... Run 'crtmanager.py init-db-key' once...` | Alles, was einen privaten Schlüssel eines Zertifikats ver- oder entschlüsseln muss (`DbKeyMissing`) | Das Schlüsselpaar für die DB-Verschlüsselung (Abschnitt 2.3.3 in `TECHNICAL_REFERENCE.de.md`) wurde noch nicht erzeugt, oder auf diesem Host fehlt die benötigte Hälfte. Führen Sie `crtmanager.py init-db-key` dort aus, wo es fehlt, oder kopieren Sie die Datei mit dem öffentlichen Schlüssel auf einen Host, der ausschließlich verschlüsselt (Abschnitt 5.4). |
| `Error: no server public key on file for this client - refusing to send this request unencrypted` | `client.py` (`list`/`request`/`info`/`retrieve`) | `client_config.json` enthält noch keinen `server_public_key` - die Registrierung wurde nie erfolgreich abgeschlossen. Führen Sie zuerst `client.py register` aus (Abschnitt 2.4.1 in `TECHNICAL_REFERENCE.de.md`); der Client verweigert bewusst den Versand, statt den Request unverschlüsselt zu senden (Abschnitt 2.3.2 in `TECHNICAL_REFERENCE.de.md`). |
| `Error: no client private key loaded - cannot sign this request` | `client.py` (dieselben Befehle) | `client_config.json` fehlt oder ihr fehlt das Feld `private_key` - führen Sie `client.py init` erneut aus. |
| `'dig' command not found - install the dnsutils (Debian/Ubuntu: bind9-dnsutils) package...` | Die standardmäßige DNS-Prüfung von `crtrequest.py` oder `--check-dns-only` | Abschnitt 2.3.2 - installieren Sie `bind9-dnsutils` oder übergeben Sie `--no-check-dns`, falls die Standardprüfung tatsächlich nicht gewünscht ist. |
| `DNS check failed for <domain>: no CNAME record found at <name> - add one pointing to <target>` | Ebenso | Der in Abschnitt 2.5.1 von `TECHNICAL_REFERENCE.de.md` beschriebene CNAME fehlt. Legen Sie ihn an und prüfen Sie erneut. |
| `CHALLENGE_ALIAS not found in certificate request config - cannot verify DNS delegation` | Ebenso | `crtrequest_config.json` fehlt oder ist unvollständig (Abschnitt 5.3). |
| `acme.sh reported success for <fqdns>, but no certificate file was found in <dir> - treating this as a failure` | `crtrequest.py`, normale Ausstellung | `acme.sh` hat sich mit `0` beendet, ohne tatsächlich `ssl.cer` zu erzeugen (Abschnitt 8.1.3) - führen Sie den Lauf mit `--debug-acme` erneut aus, um zu sehen, was laut `acme.sh` selbst passiert ist. |
| `Another crtrequest.py pass is still running after 10 minutes - try again later.` | `crtrequest.py --cert-name`/`--force-dns-refresh`, „Issue now“ in `admintui` | Ein geplanter oder ausgelöster Durchlauf hat die Sperre während der gesamten Wartezeit gehalten (Abschnitt 6.5) - meist eine lange Reihe von `acme.sh`-Aufrufen. Wiederholen Sie den Vorgang, sobald er beendet ist (`journalctl -u sslcrtsrv-crtrequest` oder `crtrequest.log`). |
| `Running as root: system user 'sslcrtsrv-issuer' doesn't exist, ...` | `crtrequest.py`, als root gestartet | Paketierte Installationen legen diesen Benutzer an (Abschnitt 4.1.1); ohne ihn läuft `crtrequest.py` weiter als root und legt Zertifikatsverzeichnisse und Logs mit root als Eigentümer an. Legen Sie den Benutzer an und setzen Sie die Eigentümer aus Abschnitt 8.1, oder führen Sie `crtrequest.py` selbst als unprivilegierten Benutzer aus. |
| Exit-Code `10` | `client.py retrieve` | Kein Fehler - die vorhandene Zertifikatsdatei war bereits genauso neu oder neuer als die abgerufene, daher wurde nichts überschrieben (Abschnitt 2.4.4 in `TECHNICAL_REFERENCE.de.md`). |
| Exit-Code `11` | `client.py retrieve --service-check` | Der Dienst hat nach `--exec` nicht das neue Zertifikat präsentiert; die bisherigen Dateien wurden wiederhergestellt und werden wieder ausgeliefert (Abschnitt 9.16). Die Ausgabe des Laufs zeigt, was jedes Ziel präsentiert hat. |
| Exit-Code `12` | `client.py retrieve --service-check` | Der Dienst funktioniert nicht, auch nach Wiederherstellung der bisherigen Dateien (Abschnitt 9.16) - den Dienst selbst prüfen. |
| `Service check before installing failed - nothing was changed:` | `client.py retrieve --service-check` | Ein Ziel hat vor der Installation keinen TLS-Handshake abgeschlossen (Abschnitt 9.16) - der Dienst läuft nicht, oder `HOST:PORT[/PROTO]` ist falsch. |
| `Could not open GeoIP database '<path>' (backend=<backend>): No module named 'maxminddb'` (bzw. `'IP2Location'`) | `scs-server`/`scs-acme-server`, beim Start | Die Bibliothek für das konfigurierte `geoip_backend` ist nicht installiert (Abschnitt 2.2/9.13) - anders als ein fehlendes `josepy` bei `scs-acme-server` führt dies **nicht** zum Absturz des Servers; es wird protokolliert und per Benachrichtigung gemeldet, und die länderbasierte Zugriffskontrolle ist einfach deaktiviert, bis das Paket installiert und der Server neu gestartet wurde. Installieren Sie `python3-maxminddb` (Debian) oder `pip install sslcrtsrv[maxmind]`/`sslcrtsrv[ip2location]`, passend zum konfigurierten `geoip_backend`. |

### 11.2. Diagnose von DNS- und ACME-Fehlern

Halten Sie sich an die Reihenfolge aus Abschnitt 9.4: zuerst die DNS-Delegation (`--check-dns-only`), dann `acme.sh` selbst (`--debug-acme`), dann die Zugangsdaten des DNS-Providers in `crtrequest_config.json`. Einige zusätzliche Punkte, die sich gezielt zu prüfen lohnen:

- **Ein Zertifikat, das „funktionierte und jetzt plötzlich fehlschlägt“**, bei jedem Erneuerungsversuch, obwohl die DNS-Prüfung in Ordnung ist, bedeutet meist, dass das PowerDNS-API-Token rotiert wurde oder abgelaufen ist (Abschnitt 9.6) - eine Prüfung der DNS-Delegation kann das nicht erkennen, da der CNAME selbst weiterhin völlig korrekt ist; lediglich die API dahinter akzeptiert die konfigurierten Zugangsdaten nicht mehr.
- **Gezielt ein Wildcard-Zertifikat schlägt fehl**, auch bei einem reinen Wildcard-Request ohne separaten SAN für die Basisdomain - prüfen Sie den/die *exakten* CNAME-Namen erneut (Abschnitt 2.5.1 in `TECHNICAL_REFERENCE.de.md`): Eine Wildcard benötigt **sowohl** `*._acme-challenge.<domain>` (nicht den Namen ohne `*.`, den ein einfaches, nicht delegiertes DNS-01-Setup erwarten würde) **als auch** `_acme-challenge.<domain>` - Let's Encrypt verlangt auch einen Nachweis der Kontrolle über die Basisdomain, selbst wenn diese nicht selbst im Zertifikat enthalten ist. `--check-dns-only` prüft beide und meldet jeden fehlenden Eintrag.
- **Der interne Zustand von `acme.sh` gerät nach einem Wechsel zwischen Staging und Produktion durcheinander** - die `force_reissue`-Logik aus Abschnitt 2.4.5 in `TECHNICAL_REFERENCE.de.md` existiert genau für diesen Fall; wenn ein Produktions-Request ein altes Staging-Zertifikat dennoch nicht wie erwartet überschreibt, prüfen Sie, ob das Flag `is_staging` des Zertifikats tatsächlich der Realität entspricht (`crtmanager.py list` zeigt es an), statt anzunehmen, dass allein das `--staging`-Flag des Requests darüber entscheidet.

### 11.3. Diagnose von Verbindungsproblemen

- **Der Client kann überhaupt keine Verbindung herstellen** (`Error connecting to server: ...`): Prüfen Sie, ob der Server tatsächlich lauscht (`scs-server` läuft, korrektes `--listen`/`--port`), ob `server_host`/`server_port` des Clients in `client_config.json` korrekt sind und ob nichts dazwischen (Firewall, Security Group) den Port blockiert. Es gibt keine automatische Wiederholung (Hinweis in Abschnitt 2.2.3 von `TECHNICAL_REFERENCE.de.md` zur ungenutzten Hilfsfunktion `retry_with_backoff`) - ein einzelner fehlgeschlagener Versuch schlägt einfach fehl; umgeben Sie den Aufruf bei Bedarf mit einer eigenen Wiederholungsschleife (z. B. dem Wiederholungsplan von Cron selbst).
- **Verbindung klappt, aber Registrierung/Requests schlagen stillschweigend fehl**: Verwenden Sie die Tabelle in Abschnitt 11.1 - der Server sendet in seiner Antwort immer ein spezifisches Feld `message` zurück, das jedes Subcommand von `client.py` ausgibt.
- **Ein `curl`-Download eines Client-Pakets „gelingt“, aber die Datei ist unbrauchbar**: Fast immer trifft ein vertippter Paketname auf die Übersichtsseite im Klartext statt auf die eigentliche Datei (Abschnitt 2.2.2 in `TECHNICAL_REFERENCE.de.md`) - verwenden Sie immer `curl -f`, das in diesem Fall deutlich fehlschlägt, statt die Übersichtsseite so zu speichern, als wäre sie der eigentliche Download. Alternativ ist auch ein Download mit jedem anderen HTTP-fähigen Tool oder einem Browser möglich.
- **Es passiert überhaupt nichts, nicht einmal ein Verbindungsversuch im Server-Log**: Prüfen Sie, ob die Verbindung tatsächlich fälschlich als HTTP erkannt wird oder umgekehrt (Protokoll-Multiplexing per Peek in Abschnitt 2.2.1 von `TECHNICAL_REFERENCE.de.md`) - das passiert nur, wenn ein Proxy/Load Balancer das allererste Byte der Verbindung umschreibt, was keine unterstützte Deployment-Topologie für dieses Protokoll ist.

### 11.4. Logs und Debug-Optionen

Es gibt kein einheitliches Logging-System - die Ausgabe jedes Tools verhält sich unterschiedlich:

- **Der laufende Server-Prozess** (`server.py` ohne Subcommand - also die eigentliche Klasse `Server`, nicht `init`/`test-notifier`) verwendet Pythons `logging`-Modul: Zeilen mit Zeitstempel (`2026-01-01 00:00:00 - INFO - ...`) auf stdout, standardmäßig zusätzlich Syslog (lokal über `/dev/log` oder ein entfernter Server, falls konfiguriert - Abschnitt 10.6). Unter `systemd` zeigt `journalctl -u sslcrtsrv-server` weiterhin dieselbe Konsolenkopie wie zuvor (Abschnitt 4.4) - Syslog ist eine Ergänzung, kein Ersatz.
- **`server.py init`/`test-notifier`, `crtmanager.py`, `cltmanager.py`, `admintui`, `client.py`**: einfache `print()`-Anweisungen auf stdout/stderr, ohne Zeitstempel, ohne Log-Datei, ohne Syslog. Unter `systemd` ist das, was `journalctl -u sslcrtsrv-server` für alles anzeigt, was ausgegeben wird, bevor der Server-Prozess tatsächlich zu lauschen beginnt; führen Sie diese Tools ansonsten direkt in einem Terminal aus.
- **`crtrequest.py`** verwendet dasselbe einheitliche Logging wie alle anderen Tools (Abschnitt 10.6): Zeilen mit Zeitstempel auf der Konsole, eine feste, rotierende Log-Datei (`log_dir`/`crtrequest.log`, Standard `/opt/sslcrtsrv/logs/crtrequest.log`) und Syslog, falls konfiguriert - unabhängig vom aktuellen Arbeitsverzeichnis, aus dem ein Cronjob, die Subprozess-Brücke von `admintui` oder ein manueller Aufruf in der Shell es gestartet hat.
- **`--debug-acme`** (`crtrequest.py`) ergänzt das eigene `--debug`-Flag von `acme.sh`, das mit Abstand die detaillierteste Informationsquelle bei einem echten ACME-/DNS-Hook-Fehler ist - der Großteil der Ausgabe stammt von `acme.sh` selbst, nicht von diesem Projekt.

### 11.5. Troubleshooting speziell für den ACME-Server

- **`scs-acme-server` startet überhaupt nicht**: Prüfen Sie die beiden Startprüfungen, die er vor allem anderen durchführt (Abschnitt 4.6) - `acme_enabled` muss `true` sein, und `acme_external_url` muss gesetzt sein; beide geben eine spezifische, umsetzbare Meldung aus, die genau benennt, was fehlt. Eine separate, auf `ImportError` basierende Meldung bedeutet, dass das Extra `acme` (`python3-josepy`) nicht installiert ist (Abschnitt 2.2/4.6).
- **Ein `new-account`-/`new-order`-/`finalize`-Request eines ACME-Clients schlägt mit einem JSON-Body `urn:ietf:params:acme:error:...` fehl**: Dies ist das standardisierte Problem-Details-Format aus RFC 8555 (`verify_acme_jws()` in Abschnitt 2.7.4 von `TECHNICAL_REFERENCE.de.md`) - die Felder `type`/`detail` im Response-Body benennen den genauen Grund (bad nonce, unauthorized, malformed, ...) weitaus präziser als alles, was serverseitig geloggt wird; die meisten ACME-Client-Bibliotheken geben diesen Body bei einem Fehler direkt aus.
- **`new-order` (oder `finalize`) schlägt mit einem eigenen Fehler-`type` fehl, der nicht mit `urn:ietf:...` beginnt**: Die projekteigenen Fehlertypen (im Gegensatz zu den Standardtypen aus RFC 8555) verwenden stattdessen einfache, HTTPS-förmige `type`-URLs - z. B. ein `orderConflict` bei einem zweiten `finalize`-Versuch für eine FQDN-Menge, für die bereits eine andere Order im Zustand `processing` ist (Hinweis zu `acme_processing_locks` in Abschnitt 2.7.3/3.6 von `TECHNICAL_REFERENCE.de.md`).
- **Eine Order bleibt weit länger als `acme_finalize_retry_after_seconds` im Zustand `processing`**: Prüfen Sie, ob `crtrequest.py` tatsächlich planmäßig läuft (Abschnitt 9.3) und ob `acme_enabled` in der von ihm gelesenen `server_config.json` auf `true` steht (Hinweis zu `--config` in Abschnitt 6.5) - der ACME-Ausstellungsdurchlauf von `crtrequest.py` wird vollständig übersprungen, wenn dieses Flag nicht gesetzt ist, genau wie der Bereinigungsdurchlauf (Abschnitt 4.6, Punkt 4). Läuft es, behandeln Sie den Fall genau wie das DNS-/`acme.sh`-Troubleshooting aus Abschnitt 9.4/11.2 - `--debug-acme` zeigt denselben zugrunde liegenden Aufruf `acme.sh --signcsr`, den auch der CSR-Relay-Pfad verwendet.
- **`finalize` schlägt mit `rateLimited` fehl, und der Administrator erhält "ACME account ...: finalize held back for ..."**: Der Account hat bereits `acme_undownloaded_limit` Zertifikate für diese Namen (innerhalb von `acme_undownloaded_window_days`), die er nie heruntergeladen hat (Abschnitt 5.1). Der Client gibt auf, bevor die Ausstellung abgeschlossen ist, und beginnt mit neuem Schlüssel von vorn - erhöhen Sie seinen eigenen Timeout (certbot `--issuance-timeout 600`) und prüfen Sie, ob die Ausstellung direkt nach `finalize` startet (nächster Punkt). Die Sperre entfällt, sobald weniger nicht heruntergeladene Zertifikate im Zeitraum liegen; mit `acme_undownloaded_limit` auf `0` sofort. In den Client-Details von admintui zeigt die Spalte *Downloaded* bei solchen Orders `never`.
- **Die Ausstellung wartet auf den geplanten Durchlauf, obwohl `acme_trigger_crtrequest_on_finalize` nicht `false` ist**: Prüfen Sie, ob `sslcrtsrv-crtrequest.path` aktiviert und aktiv ist (`systemctl status sslcrtsrv-crtrequest.path`), ob es bei verlegtem `data_dir` `<data_dir>/crtrequest.trigger` überwacht (Abschnitt 4.4), und das Log von `scs-acme-server` auf `Could not write crtrequest trigger file` - die Datei muss für `sslcrtsrv` beschreibbar sein. Jedes `finalize` sollte als Durchlauf in `journalctl -u sslcrtsrv-crtrequest` erscheinen.
- **Der eigene Request-/Retry-Timeout eines echten ACME-Clients ist kürzer als das Cron-Intervall von `crtrequest.py` in diesem Deployment**: Manche ACME-Client-Implementierungen haben einen fest codierten clientseitigen Timeout für `finalize`, der kürzer ist, als es allein `Retry-After` nahelegen würde (`ACME_SERVER_DESIGN.md` §11 risk 3) - standardmäßig startet `acme_trigger_crtrequest_on_finalize` die Ausstellung direkt nach `finalize`, und `acme_finalize_retry_after_seconds` (15) hält den Client beim Abfragen, sodass die Ausstellung meist rechtzeitig abgeschlossen ist. Reicht das nicht, erhöhen Sie nach Möglichkeit den Timeout des Clients; `acme_undownloaded_limit` verhindert, dass ein solcher Client nicht heruntergeladene Zertifikate ansammelt (siehe den Punkt zu `rateLimited` oben).
- **Ein ACME-Client (z. B. eine FortiGate) meldet „This order is not ready to be finalized“, und das Log von `scs-acme-server` zeigt `finalize rejected (orderNotReady): ... order.status=valid`**: Der Client hat nach einem früheren `finalize` das Warten aufgegeben, nimmt nun die gespeicherte Order wieder auf und finalisiert sie erneut, statt das Zertifikat herunterzuladen. Mit demselben Schlüssel wie zuvor antwortet der Server mit dem aktuellen Zustand der Order (geloggt als `finalize repeated for an already finalized order with the same key`), und der Client kann das Zertifikat herunterladen. Mit einem neuen Schlüssel (`csr_key_matches=False` im Log) muss der Client eine neue Order beginnen. Entfernen Sie dazu die ACME-Registrierung des Zertifikats auf dem Client oder legen Sie sie neu an. Lassen Sie `acme_trigger_crtrequest_on_finalize` (Abschnitt 5.1) aktiviert (Standard), damit die Ausstellung abgeschlossen ist, bevor der Client aufgibt.
- **Ein ACME-Client verweigert selbst das Fortfahren nach dem Schritt `authz`/`chall`** und meldet einen unbekannten Challenge-`type`: Dies ist das höchstpriorisierte offene Risiko dieses Designs (Abschnitt 2.7.4 in `TECHNICAL_REFERENCE.de.md`/`ACME_SERVER_DESIGN.md` §11 risk 1) - das Authorization-Objekt ist schemakonform, beschreibt aber eine Admin-Freigabe statt einer echten Challenge, und ob die JSON-Verarbeitung eines bestimmten Clients einen unbekannten `type`-String toleriert, auch wenn `status` bereits `valid` ist, ist nicht gegen jeden realen Client getestet. Tritt dies auf, handelt es sich um eine echte architektonische Einschränkung dieses v1-Designs, nicht um eine Fehlkonfiguration - auf Seiten dieses Servers gibt es derzeit keinen Workaround.
- **`cltmanager.py acme_confirm`/`listall` zeigt einen Account an, aber es erscheinen nie Orders dafür**: Prüfen Sie, ob der Account tatsächlich bestätigt ist (`status='confirmed'`, nicht `'registered'`) - `new-order`-Aufrufe eines unbestätigten Accounts werden genauso abgelehnt wie Requests eines unbestätigten klassischen Clients (die Ebenen der Zugriffskontrolle aus Abschnitt 2.4.1 in `TECHNICAL_REFERENCE.de.md` gelten hier identisch).
- **Ein bestätigter Account erhält plötzlich bei jedem Request `403`/"Account is not yet confirmed"**: Prüfen Sie, ob für ihn ein IP-Pin gesetzt ist (`cltmanager.py list <client-id>`, Abschnitt 9.10) - eine Pin-Abweichung ist in der Antwort selbst bewusst nicht von „nicht bestätigt“ zu unterscheiden. Kommt der Request tatsächlich von hinter dem Reverse Proxy, prüfen Sie außerdem, ob `acme_trusted_proxy_ip` (Abschnitt 4.6/5.1) auf die tatsächliche Adresse dieses Proxys gesetzt ist - andernfalls scheint jeder Request vom Proxy zu stammen und passt nie zu einem Pin, der auf die echte Adresse des Clients gesetzt ist.
- **`new-order` schlägt mit `malformed` und einer Meldung zu einem bestimmten Identifier-Wert fehl**: Die grundlegende Syntaxvalidierung (Endpunkt-Tabelle in Abschnitt 2.7.2 von `TECHNICAL_REFERENCE.de.md`) hat ihn abgelehnt, bevor überhaupt eine Order angelegt wurde - Leerzeichen/Steuerzeichen, eine falsch platzierte oder doppelte Wildcard, ein leeres Label (ein versehentlicher doppelter Punkt), ein zu langes Label bzw. ein zu langer Wert oder ein Wert, der tatsächlich ein IP-Adress-Literal statt eines Domainnamens ist (`type: "dns"` erfordert einen echten DNS-Namen - Orders mit IP-Identifiern werden überhaupt nicht unterstützt). Das Feld `detail` nennt den genauen Grund.

---

## 12. Anhänge

### A. Kommandozeilen-Kurzreferenz

```
scs-server [init | test-notifier] [options]
scs-client <init|register|request|rekey|listcerts|info|retrieve|checkversion|listpackages|update> [options]
scs-crtmanager <list|addlocal|update|delete|delete-invalid|warn-stale-downloads|set-provider|init-db-key|migrate-encrypt-keys> [options]
scs-cltmanager <listall|list|registration_command|confirm|acme_confirm|revoke|delete|assign|revoke_permission|set_expiry|clean_requests|set_allowed_ip> [options]
scs-crtrequest [--cert-name FQDNS] [--staging] [--force] [--debug-acme]
               [--no-check-dns | --check-dns-only] [--force-dns-refresh] [--notify] [--config PATH]
scs-admintui
scs-dbmigrate <upgrade-schema | migrate> [options]
scs-acme-server [--config PATH]
python3 build-tarballs.py [--output-dir DIR]
```

Vollständige Details zu Optionen und Subcommands: Abschnitt 6. Jeder Befehl akzeptiert außerdem `-h`/`--help` und `--version`.

### B. Exit-Codes

| Tool | `0` | `1` | Sonstige |
|---|---|---|---|
| `server.py` | Konfiguration existiert und wurde geladen / Server wurde normal beendet (`Ctrl+C`) | Fehlende/ungültige Konfigurationsdatei | `test-notifier`: `0`/`1` je nachdem, ob die Testnachricht tatsächlich erfolgreich gesendet wurde |
| `client.py` | Erfolg; `checkversion`: ebenfalls `0`, wenn der Server dieselbe oder eine ältere Version hat | Fehlende Konfiguration, Verbindungsfehler oder ein vom Subcommand gemeldeter Fehler; `checkversion`: **`1`** bedeutet hier speziell, dass der Server neuer als dieser Client ist, kein Kommunikationsfehler | `retrieve`: **`10`** - eine vorhandene, noch gültige Zertifikatsdatei wurde unverändert gelassen statt überschrieben (Abschnitt 2.4.4 in `TECHNICAL_REFERENCE.de.md`) - kein Fehler |
| `crtmanager.py` | Erfolg (einschließlich eines Aufrufs ohne Subcommand, der die Hilfe ausgibt - siehe unten) | Jeder gemeldete Fehler | Ohne Subcommand beendet sich das Tool tatsächlich mit `1` (nach Ausgabe der Hilfe) - die einzige Ausnahme vom Muster „0 bei No-op“ in dieser Zeile |
| `cltmanager.py` | Die angeforderte Operation war tatsächlich erfolgreich | Jeder gemeldete Fehler - nicht gefunden, ungültige Eingabe oder der Benutzer hat eine interaktive Ja/Nein-Abfrage abgelehnt | - |
| `crtrequest.py` | Jedes verarbeitete Zertifikat befindet sich am Ende in einem einwandfreien Zustand | Ein Zertifikat ist fehlgeschlagen, oder eine unbehandelte Exception ist aufgetreten | - |
| `acme_server.py` | Server wurde normal beendet (`Ctrl+C`) | Fehlende/ungültige `server_config.json`, `acme_enabled` nicht `true`, `acme_external_url` fehlt oder das Extra `acme` (`josepy`) ist nicht installiert | - |

Das Ablehnen einer interaktiven `confirm`-/`revoke`-/`delete`-Abfrage mit "no" führt zu Exit-Code `1` (es wurde nichts getan, wie bei jedem anderen Fehler) - der eigene `delete`-Befehl von `crtmanager.py` behandelt eine abgelehnte Bestätigung dagegen als `0`, sodass die beiden Tools in genau diesem einen Punkt nicht vollständig konsistent sind; der Pfad für eine abgelehnte Bestätigung bei `cltmanager.py clean_requests` beendet sich dagegen mit `0`, passend zu `crtmanager.py`.

---

### C. Glossar der Statuscodes und Konstanten

Verschoben nach `TECHNICAL_REFERENCE.de.md` Abschnitt 4.

---

### D. Changelog / Versionshistorie

Wird hier nicht dupliziert - `debian/changelog` (im Standardformat von Debian) ist die maßgebliche, aktiv gepflegte Historie, und `sslcrtsrv.__version__` stimmt immer mit der Upstream-Version des obersten Eintrags überein (Abschnitt 2.6 in `TECHNICAL_REFERENCE.de.md` erklärt, warum dies beim Build erzwungen wird und nicht nur eine Konvention ist). Lesen Sie die Datei direkt oder verwenden Sie `dpkg-parsechangelog`, wenn Sie mit dem Quellcode eines installierten Pakets arbeiten. Der öffentliche GitHub-Mirror enthält in seinem Wurzelverzeichnis zusätzlich eine generierte `CHANGELOG.md` - derselbe Inhalt als einfaches Markdown, für alle, die das Debian-Format nicht selbst parsen möchten; `internal/tools/publish_public_repo.py` erzeugt sie bei jeder Veröffentlichung neu aus `debian/changelog`, sodass `debian/changelog` die einzige Stelle bleibt, die tatsächlich bearbeitet wird.
