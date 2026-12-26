# SSLCrtSrv Technische Referenz

*Version: 1.0.3 / Letzte Aktualisierung: 2026-12-26* 

Dieses Dokument enthält das aus `MANUAL.de.MD` ausgelagerte technische Material und Hintergrundwissen - Protokoll-Interna, das Verschlüsselungsmodell, das Datenbankschema und den Vergleich mit alternativen Ansätzen. Nichts davon wird für die tägliche Installation, Konfiguration oder Administration benötigt (siehe dazu `MANUAL.de.MD`) - es richtet sich an alle, die diese Codebasis erweitern, ihre Sicherheitseigenschaften auditieren, sie mit Alternativen vergleichen oder aus anderen Gründen verstehen müssen, *warum* und *wie* sie funktioniert, statt nur, *wie man sie betreibt*.

Speziell für den ACME-Server (RFC 8555) ist Abschnitt 2.7 weiter unten lediglich eine knappe Zusammenfassung der Architektur - `docs/internal/planning/ACME_SERVER_DESIGN.md` ist das maßgebliche, erschöpfende Designdokument (Protokollablauf Byte für Byte, das genaue Verhalten jedes Endpoints, die vollständige Concurrency-Analyse und die komplette Liste offener Risiken); dieser Abschnitt existiert nur, damit die übrige Darstellung der Systemarchitektur in diesem Dokument dort, wo ACME hingehört, keine Lücke hat, und nicht, um jenes Dokument zu duplizieren.

Querverweise auf `MANUAL.de.MD` und `ACME_SERVER_DESIGN.md` werden durchgehend explizit mit Dateinamen gekennzeichnet; ein bloßes „Abschnitt X.Y“ bezeichnet immer einen Abschnitt dieses Dokuments.

## Inhaltsverzeichnis

- [1. Vergleich mit alternativen Ansätzen](#1-vergleich-mit-alternativen-ansätzen)
  - [1.1. Lokale ACME-Clients (acme.sh, Certbot)](#11-lokale-acme-clients-acmesh-certbot)
  - [1.2. ACME über Konfigurationsmanagement (Ansible, Puppet, Chef, Salt)](#12-acme-über-konfigurationsmanagement-ansible-puppet-chef-salt)
  - [1.3. Automatisches HTTPS am Reverse Proxy/Edge (Caddy, Traefik)](#13-automatisches-https-am-reverse-proxyedge-caddy-traefik)
  - [1.4. Kubernetes cert-manager](#14-kubernetes-cert-manager)
  - [1.5. Interne/private PKI (step-ca, PKI-Engine von HashiCorp Vault, Active Directory Certificate Services)](#15-interneprivate-pki-step-ca-pki-engine-von-hashicorp-vault-active-directory-certificate-services)
  - [1.6. Klassische manuelle Ausstellung und Verteilung](#16-klassische-manuelle-ausstellung-und-verteilung)
  - [1.7. SSLCrtSrv im Vergleich](#17-sslcrtsrv-im-vergleich)
  - [1.8. Zusammenfassende Vergleichstabelle](#18-zusammenfassende-vergleichstabelle)

- [2. Architektur und technisches Design](#2-architektur-und-technisches-design)
  - [2.1. Komponentenübersicht und Zusammenspiel](#21-komponentenübersicht-und-zusammenspiel)
  - [2.2. Client/Server-Netzwerkprotokoll](#22-clientserver-netzwerkprotokoll)
    - [2.2.1. Eigenes Binärprotokoll](#221-eigenes-binärprotokoll)
    - [2.2.2. HTTP-Piggyback-Protokoll (Auslieferung der Client-Pakete)](#222-http-piggyback-protokoll-auslieferung-der-client-pakete)
    - [2.2.3. Nachrichtentypen und Austauschabläufe](#223-nachrichtentypen-und-austauschabläufe)
    - [2.2.4. Nachrichtenschemata und Feldreferenz](#224-nachrichtenschemata-und-feldreferenz)
  - [2.3. Verschlüsselungs- und Sicherheitsmodell](#23-verschlüsselungs--und-sicherheitsmodell)
    - [2.3.1. Identitäts-Schlüsselpaar des Servers](#231-identitäts-schlüsselpaar-des-servers)
    - [2.3.2. Signierung und Verschlüsselung von Nachrichten bei der Übertragung](#232-signierung-und-verschlüsselung-von-nachrichten-bei-der-übertragung)
    - [2.3.3. Verschlüsselung der Datenbank im Ruhezustand](#233-verschlüsselung-der-datenbank-im-ruhezustand)
    - [2.3.4. Registration Secret und Anti-Replay-Schutz](#234-registration-secret-und-anti-replay-schutz)
    - [2.3.5. Berechtigungsmodell für Dateien und Verzeichnisse](#235-berechtigungsmodell-für-dateien-und-verzeichnisse)
    - [2.3.6. Sicherheitsanalyse des Protokolls: Schutz vor Identitätsvortäuschung und Umgang mit fehlerhaften Eingaben](#236-sicherheitsanalyse-des-protokolls-schutz-vor-identitätsvortäuschung-und-umgang-mit-fehlerhaften-eingaben)
  - [2.4. Lebenszyklus von Zertifikaten](#24-lebenszyklus-von-zertifikaten)
    - [2.4.1. Registrierung und Bestätigung von Clients](#241-registrierung-und-bestätigung-von-clients)
    - [2.4.2. Zertifikats-Request und Freigabe durch den Administrator](#242-zertifikats-request-und-freigabe-durch-den-administrator)
    - [2.4.3. ACME-Ausstellung über acme.sh](#243-acme-ausstellung-über-acmesh)
    - [2.4.4. Abruf von Zertifikaten und clientseitige Speicherung](#244-abruf-von-zertifikaten-und-clientseitige-speicherung)
    - [2.4.5. Erneuerung, Ablauf und Behandlung von Staging/Production](#245-erneuerung-ablauf-und-behandlung-von-stagingproduction)
    - [2.4.6. Private Schlüssel beim Client (CSR-Modus)](#246-private-schlüssel-beim-client-csr-modus)
  - [2.5. Design der DNS-01-Delegation](#25-design-der-dns-01-delegation)
    - [2.5.1. CNAME-Delegationsschema](#251-cname-delegationsschema)
    - [2.5.2. DNS-Prüfung (Standard / --no-check-dns / --check-dns-only)](#252-dns-prüfung-standard----no-check-dns----check-dns-only)
  - [2.6. Live-Reload und Versionierung der Konfiguration](#26-live-reload-und-versionierung-der-konfiguration)
  - [2.7. ACME-Server-Schnittstelle (RFC 8555)](#27-acme-server-schnittstelle-rfc-8555)
    - [2.7.1. Zwei parallele Schnittstellen, eine gemeinsame Datenbank](#271-zwei-parallele-schnittstellen-eine-gemeinsame-datenbank)
    - [2.7.2. Protokollablauf und Endpoints](#272-protokollablauf-und-endpoints)
    - [2.7.3. Datenmodell](#273-datenmodell)
    - [2.7.4. Sicherheitsmodell und bewusste Vereinfachungen](#274-sicherheitsmodell-und-bewusste-vereinfachungen)
    - [2.7.5. Auto-Approval für Trusted Clients (EAB / Contact-Token-Grants)](#275-auto-approval-für-trusted-clients-eab--contact-token-grants)

- [3. Datenbankschema](#3-datenbankschema)
  - [3.1. clients](#31-clients)
  - [3.2. certificates](#32-certificates)
  - [3.3. client_certificate_relations](#33-client_certificate_relations)
  - [3.4. used_nonces](#34-used_nonces)
  - [3.5. Austauschbare Datenbank-Backends](#35-austauschbare-datenbank-backends)
  - [3.6. ACME-Tabellen: acme_orders, acme_certificates, acme_processing_locks, acme_nonces](#36-acme-tabellen-acme_orders-acme_certificates-acme_processing_locks-acme_nonces)
  - [3.7. acme_trust_grants](#37-acme_trust_grants)

- [4. Glossar der Statuscodes und Konstanten](#4-glossar-der-statuscodes-und-konstanten)

---

## 1. Vergleich mit alternativen Ansätzen

SSLCrtSrv ist einer von mehreren etablierten Wegen, das in Abschnitt 1.1 von `MANUAL.de.MD` beschriebene Problem des Zertifikatslebenszyklus zu lösen, nicht der einzige. Dieser Abschnitt ist ein neutraler technischer Vergleich, der bei der Entscheidung helfen soll, was in eine bestimmte Umgebung tatsächlich passt - und nicht dafür argumentieren soll, SSLCrtSrv den Alternativen vorzuziehen. Jede der folgenden Lösungen, SSLCrtSrv eingeschlossen, wird mit ihren echten Stärken und Schwächen beschrieben; mehrere der hier genannten Einschränkungen von SSLCrtSrv sind reale, aktuelle Lücken (mit Querverweisen auf die Stellen in diesem Handbuch, an denen sie ausführlicher behandelt werden) und keine vorsichtig klingenden Floskeln. Keiner dieser Ansätze schließt die anderen aus - es ist üblich und oft richtig, dass eine Organisation mehrere davon gleichzeitig für verschiedene Teile ihrer Infrastruktur einsetzt (z. B. den eigenen `cert-manager` eines Kubernetes-Clusters neben SSLCrtSrv oder Ansible für alles außerhalb dieses Clusters).

Jeder der folgenden Unterabschnitte behandelt: worum es sich bei dem Ansatz handelt, seine **Stärken**, seine **Schwächen**, die Situationen, für die er besonders gut geeignet ist (**Chancen**), und die Situationen, in denen er eher zur Belastung wird (**Risiken**).

### 1.1. Lokale ACME-Clients (acme.sh, Certbot)

`acme.sh` oder Certbot werden direkt auf dem Host ausgeführt, der das Zertifikat benötigt - der häufigste Ausgangspunkt und das, wozu die meisten Sysadmins zuerst greifen. Die Ausstellung erfolgt entweder per HTTP-01 (der Host liefert eine Challenge-Datei über reines HTTP aus) oder per DNS-01 (der Host verfügt selbst über Zugangsdaten für die API des DNS-Providers).

**Stärken**
- Minimal viele bewegliche Teile - keine Server-Komponente, kein eigenes Protokoll, nichts Zusätzliches zu betreiben oder abzusichern außer dem Client-Tool selbst.
- Äußerst ausgereift, in Distributionen paketiert, mit riesiger Community und Dokumentation; nicht ohne Grund die Standardwahl.
- Direkte Kontrolle und unmittelbares Feedback - der Host, der das Zertifikat anfordert, ist auch der Host, der es verwendet.
- Insbesondere Certbot bietet Plugins für viele Webserver, die Reload/Neukonfiguration automatisch erledigen.

**Schwächen**
- Jeder Host benötigt entweder öffentliche HTTP-Erreichbarkeit (HTTP-01) oder eine eigene Kopie der DNS-API-Zugangsdaten (DNS-01) - genau die beiden Bedingungen, die Abschnitt 1.1 von `MANUAL.de.MD` als nicht immer akzeptabel benennt (Mailserver, interne Appliances, eine Security Policy, die es ablehnt, DNS-Schreibzugangsdaten an jeden Host herauszugeben).
- HTTP-01 setzt speziell voraus, dass der Host zum Zeitpunkt, an dem die CA die Challenge validiert, unter der eigenen Adresse der Domain tatsächlich eingehend erreichbar ist - ein Host hinter NAT ohne Portweiterleitung, an einem Anschluss mit Carrier-Grade-NAT/dynamischer IP oder anderweitig durch eine Firewall abgeschottet, kann HTTP-01 überhaupt nicht nutzen, ohne zusätzlich dieses separate Erreichbarkeitsproblem zu lösen (Portweiterleitung, eine statische IP, dynamisches DNS oder ein Tunnel/VPN). Der DNS-01-Modus hat keine solche Anforderung - er benötigt nur *ausgehende* Konnektivität vom Host zur CA und zur API des DNS-Providers -, sodass ein Host hinter NAT/mit dynamischer IP `acme.sh`/Certbot im DNS-01-Modus weiterhin nutzen kann, sofern er bereit ist, DNS-API-Zugangsdaten direkt vorzuhalten (das oben genannte separate Problem).
- Kein zentrales Inventar: Über Dutzende oder Hunderte Hosts hinweg verwaltet jeder seinen Erneuerungsstatus unabhängig - die Frage „was läuft wo ab“ zu beantworten, erfordert externe Tools oder die manuelle Prüfung jedes einzelnen Hosts.
- Kein zentrales Autorisierungskonzept - alles, was die DNS-/API-Zugangsdaten besitzt oder für eine HTTP-01-Challenge erreichbar ist, kann ein Zertifikat für diesen Namen erhalten. Das ist in Ordnung, wenn eine Organisation ihre eigene Zone kontrolliert; ein echtes Problem dagegen für einen Reseller, der Zertifikate im Auftrag vieler unabhängiger Kunden ausstellt (Abschnitt 1.1 von `MANUAL.de.MD`), da es bedeutet, dem Host jedes Kunden in irgendeiner Form Zugriff auf die ausstellende Infrastruktur zu geben.
- Die Erneuerung ist typischerweise ein Cronjob/systemd-Timer pro Host; eine flottenweite Änderung (z. B. die Rotation eines DNS-Provider-Tokens) bedeutet, jeden Host einzeln anzufassen.

**Chancen**
- Eine einzelne Organisation mit einer DNS-Zone unter eigener Kontrolle und Hosts, die entweder HTTP-01 bedienen oder DNS-Zugangsdaten sicher direkt vorhalten können. Die richtige, einfachste Wahl für kleine bis mittlere Flotten ohne Reseller-/Multi-Tenant-Aspekt.

**Risiken**
- Skaliert schlecht, sowohl betrieblich als auch unter Sicherheits- und Blast-Radius-Gesichtspunkten, wenn die Anzahl der Hosts - und insbesondere die Anzahl unabhängiger Vertrauensdomänen (z. B. verschiedener Kunden) - wächst. Auf jeden Host kopierte DNS-/API-Zugangsdaten sind eine große, schwer zu auditierende Angriffsfläche; ein einziger kompromittierter Host mit einem zonenweiten Token kann potenziell jeden Namen in dieser Zone beeinträchtigen, nicht nur seinen eigenen.

### 1.2. ACME über Konfigurationsmanagement (Ansible, Puppet, Chef, Salt)

Dieselbe zugrunde liegende ACME-Mechanik wie in 1.1, jedoch zentral über ein Konfigurationsmanagement-Tool orchestriert - z. B. über das Ansible-Modul `community.crypto.acme_certificate` oder ein entsprechendes Puppet-/Chef-/Salt-Modul -, typischerweise pro Host oder pro Rolle aus einem Repository heraus per Template erzeugt.

**Stärken**
- Zentralisiert die *Definition* dessen, was existieren soll (welche Hosts welche Zertifikate erhalten), an einem auditierbaren, versionskontrollierten Ort - eine echte Verbesserung gegenüber dem Auseinanderdriften pro Host bei 1.1.
- Nutzt Infrastruktur und Know-how, die viele Organisationen bereits haben: vorhandenes Inventar, vorhandenes CI/CD, vorhandene Secrets-Integration (Ansible Vault, ein HashiCorp-Vault-Lookup-Plugin usw.), statt ein weiteres maßgeschneidertes System hinzuzufügen.
- Kann das Zertifikat als Teil eines größeren Konfigurationslaufs ausrollen - Server-Konfiguration per Template erzeugen und Dienste im selben Durchgang neu starten, in dem ein neues Zertifikat ausgestellt wird.
- Push-basiert - der Ziel-Host selbst muss weder öffentlich exponiert sein noch einen zentralen Zertifikatsdienst erreichen können; nur der Control Node benötigt einen Pfad (seinen üblichen Management-Zugang, SSH/WinRM) zum Ziel.

**Schwächen**
- In den meisten gängigen Setups unter der Haube weiterhin grundsätzlich DNS-01-/HTTP-01-Ausstellung pro Host - wenn der Playbook-Lauf dem Ziel-Host die DNS-Zugangsdaten gibt, damit er für sich selbst ausstellt, verbessert das zwar das *Tracking* von 1.1, nicht aber dessen Problem der *Verteilung von Zugangsdaten*. (Die Ausstellung auf einem delegierten Host zu zentralisieren und nur das Ergebnis zu verteilen, ist möglich, entspricht aber nicht der typischen Nutzung dieser Module und rückt dem Geiste nach näher an das eigene Modell von SSLCrtSrv heran.)
- Die oben genannte Stärke des Push-Modells, „keine öffentliche Exposition nötig“, hat spiegelbildlich ihren Preis: Der *Control Node* benötigt weiterhin einen eingehenden Pfad (SSH/WinRM) zu jedem verwalteten Host, und zwar genau dann, wenn er laufen muss. Ein Ziel hinter NAT ohne Portweiterleitung, mit einer dynamischen/unvorhersehbaren IP oder anderweitig nicht direkt von dort erreichbar, wo der Control Node steht, bricht dieses Modell genauso gründlich wie HTTP-01 (1.1) - die Abhilfe (ein Site-to-Site-VPN, ein Reverse-Tunnel, ein Mesh-Netzwerk wie Tailscale/WireGuard oder der Wechsel zu einem Pull-basierten Agent wie `ansible-pull`/einem Puppet-/Salt-Agent, der stattdessen nach außen pollt) ist selbst zusätzliche Infrastruktur, die aufgebaut und am Laufen gehalten werden muss, und nichts, was diese Tools standardmäßig lösen. Dies ist ein häufiges reales Hindernis genau für das in Abschnitt 1.1 von `MANUAL.de.MD` beschriebene Szenario Reseller/MSP zu Kundenstandort, bei dem die Geräte des Kunden häufig hinter NAT stehen, an einem Anschluss nach Art eines Privatkundenanschlusses mit dynamischer IP hängen oder schlicht über einen Netzwerkpfad erreicht werden, den der Provider nicht kontrolliert.
- Eine Erneuerung findet nur statt, wenn das Playbook tatsächlich läuft - ein geplanter Job (per Cron ausgelöstes `ansible-playbook`, ein AWX-/Tower-/Semaphore-Job, eine CI-Pipeline) muss separat aufgebaut und gepflegt werden; nichts überwacht Ablaufdaten und stößt proaktiv einen Lauf an.
- Erfordert das Control-Plane-Vertrauen und die Konnektivität des CM-Tools zu jedem verwalteten Host - selbst eine Angriffsfläche, und eine breitere, als ein zweckgebundenes Protokoll benötigt (Abschnitt 2.3). Speziell in einer Beziehung zwischen Dienstleister und Kunde bedeutet dies typischerweise, den Kunden zu bitten, SSH-/WinRM-Zugang (also faktisch administrativen Zugang) zu seinen Systemen zu gewähren - ein Zugriffsniveau, das viele Kunden einem Dritten nicht einräumen wollen oder vertraglich nicht einräumen dürfen, unabhängig davon, ob das oben genannte Konnektivitätsproblem überhaupt gelöst ist.
- Die Autorisierung pro Client ist das, was die Playbook-/Inventar-Logik codiert - flexibel, aber in allgemeinem CM/YAML/Templating ausgedrückt statt in einem dedizierten Berechtigungsmodell; die Frage „warum hat Host X Zugriff auf Zertifikat Y“ zu auditieren, bedeutet, Playbook- und Inventar-Logik zu lesen, statt eine einzige zweckgebundene Tabelle zu prüfen (Abschnitt 3.3).
- Keine eingebaute Verschlüsselung privater Schlüssel im Ruhezustand über das hinaus, was das Secrets-Handling des CM-Tools selbst bietet.

**Chancen**
- Organisationen, die Ansible/Puppet/Chef/Salt bereits in großem Maßstab für die allgemeine Konfiguration einsetzen, über ein ausgereiftes Secrets-Management verfügen und die Zertifikatsausstellung lieber in diesen bestehenden Workflow integrieren, als ein separates System zu betreiben.

**Risiken**
- Das Scheduling-Modell „einfach öfter laufen lassen“ kann stillschweigend aufhören, tatsächlich zu erneuern - ein defekter Cron-Eintrag, ein außer Betrieb genommener Control Host, ein unbemerkt fehlschlagender CI-Job -, ohne dediziertes Monitoring für genau diesen Fehlerfall, sofern es nicht jemand aufbaut.

### 1.3. Automatisches HTTPS am Reverse Proxy/Edge (Caddy, Traefik)

Die nach außen gerichtete Edge-Komponente fordert ihre eigenen Zertifikate automatisch an und erneuert sie (meist per HTTP-01 oder TLS-ALPN-01), transparent für alles, was dahinter läuft.

**Stärken**
- Nach der Einrichtung praktisch null Betriebsaufwand - oft buchstäblich keine zusätzliche Konfiguration außer der Angabe des Hostnamens.
- Kein separates Zertifikatsverwaltungssystem, keine Datenbank und kein Protokoll, das betrieben oder abgesichert werden müsste - der Edge-Server musste ohnehin laufen; dies ist eine Funktion von ihm, kein Zusatz.
- Hervorragend geeignet für viele unabhängige, nach außen gerichtete Webdienste mit minimalem Aufwand - eine starke Standardwahl für kleine Teams, Homelabs und viele produktive Deployments gleichermaßen.

**Schwächen**
- Löst das Problem nur für das, was TLS genau an diesem Proxy/Edge terminiert - nicht anwendbar auf Nicht-HTTP-Dienste (Mailserver, interne Appliances, Datenbank-TLS, Embedded-/IoT-Geräte) oder auf ein Zertifikat, das eine Flotte *anderer* Hosts, die keine Proxys sind, jeweils für eigene Zwecke benötigt.
- Kein zentrales Inventar, kein hostübergreifendes Autorisierungsmodell, keine Verteilung über die Proxy-Instanz selbst hinaus - das Zertifikat steht und fällt mit dem eigenen Zustand dieser einen Komponente.
- Typischerweise nur HTTP-01/TLS-ALPN-01, wofür der Edge selbst zum Validierungszeitpunkt der öffentlich, eingehend erreichbare Endpunkt der Domain sein muss - genau die Bedingung, die DNS-01-basierte Ansätze (einschließlich SSLCrtSrv) umgehen sollen, und eine, die ein Deployment hinter NAT oder mit dynamischer IP nicht erfüllen kann, ohne zusätzlich dieses Erreichbarkeitsproblem separat zu lösen (Portweiterleitung, dynamisches DNS, ein Tunnel). Einige dieser Tools (z. B. Caddy) unterstützen als Workaround auch DNS-01 über Provider-Plugins, was das Erreichbarkeitsproblem umgeht, aber die Frage der Verteilung von DNS-Zugangsdaten aus 1.1/1.2 auf dem Edge-Gerät selbst wieder aufwirft.
- Mehrere unabhängige Edge-Instanzen, die für überlappende oder gemeinsam genutzte Domains ausstellen, haben keine Koordination, sofern das Tool nicht selbst eine Shared-Storage-/Clustering-Funktion dafür bietet - was wiederum zusätzliche Infrastruktur ist, die betrieben werden muss.

**Chancen**
- Nach außen gerichtete Webdienste, bei denen der Reverse Proxy/Load Balancer ohnehin der natürliche TLS-Terminierungspunkt ist und nichts anderes in der Flotte dasselbe Zertifikatsmaterial benötigt.

**Risiken**
- Organisationen, die hier für den einfachen Web-Fall einsteigen und später feststellen, dass sie ohnehin Zertifikate für Nicht-HTTP-Dienste brauchen, und dann nur für diese einen zweiten, davon unabhängigen Mechanismus anflanschen - es lohnt sich, das vorab zu bedenken, wenn dieser Bedarf absehbar ist.

### 1.4. Kubernetes cert-manager

Das Kubernetes-native Gegenstück zu 1.3: ein im Cluster laufender Controller, der `Certificate`-Custom-Resources überwacht, die Ausstellung über ACME (oder eine interne CA oder Vault) steuert und das Ergebnis als Kubernetes-`Secret` ablegt, das Pods mounten können.

**Stärken**
- Tief in das Reconciliation-Modell von Kubernetes integriert - eine `Certificate`-Ressource, ihre Erneuerung, Rotation und Nutzung durch einen Ingress oder Pod folgen denselben Mustern wie alles andere im Cluster.
- Ausgereift und weit verbreitet, mit vielen unterstützten Issuern (ACME, Vault, eine private CA, selbstsigniert) hinter einer einheitlichen API.
- Starke Integration in das Ökosystem (Ingress-Controller, ExternalDNS und andere bauen direkt darauf auf).

**Schwächen**
- Nur Kubernetes - nicht anwendbar auf Bare-Metal-/VM-Flotten, Netzwerk-Appliances oder irgendetwas außerhalb eines Clusters, was die eigentliche Zielumgebung von SSLCrtSrv ist.
- Bringt die volle betriebliche Komplexität eines Kubernetes-Controllers (RBAC, CRDs, ein eigener Upgrade-Rhythmus) allein für die Zertifikatsautomatisierung mit sich, falls nicht ohnehin aus anderen Gründen ein Cluster existiert.

**Chancen**
- Jede Organisation, die bereits Kubernetes betreibt und Zertifikate für Workloads im Cluster benötigt - dort nahezu die Standardwahl.

**Risiken**
- Außerhalb des eigenen Ökosystems keine realistische Alternative - hier hauptsächlich aufgeführt, um festzuhalten, dass „der Zertifikatslebenszyklus ist Aufgabe der Plattform“ meist die richtige Entscheidung ist, *wenn* diese Plattform bereits im Einsatz ist, und andernfalls eine schlechte.

### 1.5. Interne/private PKI (step-ca, PKI-Engine von HashiCorp Vault, Active Directory Certificate Services)

Eine selbst betriebene oder gemanagte private Zertifizierungsstelle, die Zertifikate ausstellt, denen nur innerhalb des eigenen Trust Stores einer Organisation vertraut wird - standardmäßig nicht öffentlich von Browsern/Clients vertraut -, typischerweise genutzt über die eigene API der CA, einen ACME-kompatiblen Endpunkt oder einen Workflow mit kurzlebigen Zertifikaten.

**Stärken**
- Speziell für rein internes Vertrauen gebaut (mTLS zwischen Diensten, interne Web-UIs, VPN-/Gerätezertifikate) - ein grundlegend anderes Problem als die Beschaffung eines öffentlich vertrauenswürdigen Zertifikats.
- Kann sehr kurzlebige Zertifikate ausstellen, die an eine starke Workload-/Maschinenidentität gebunden sind (z. B. SPIFFE/SPIRE-Integration mit step-ca oder Vault) - eine Fähigkeit, die keines der auf öffentliche CAs ausgerichteten Tools in diesem Vergleich anstrebt.
- Volle Kontrolle über CA-Policy, Zertifikatslaufzeiten und Widerruf, ohne Abhängigkeit von den Rate Limits oder der Verfügbarkeit einer externen CA.

**Schwächen**
- Löst ein anderes Problem als die Ausstellung mit öffentlichem Vertrauen: Die Zertifikate einer internen CA werden vom öffentlichen Internet oder gewöhnlichen Browsern nicht akzeptiert, sofern ihrem Root nicht überall dort, wo sie benötigt werden, bewusst vertraut wird - ein reales, separates Verteilungsproblem (Trust-Store-Verwaltung über alle nutzenden Clients hinweg).
- Der Betrieb einer CA, selbst einer kleinen internen, bringt echte betriebliche und sicherheitsrelevante Verantwortung mit sich (Schutz der Root-/Intermediate-Schlüssel, Widerrufsinfrastruktur, Audit-Trail), die leicht unterschätzt wird.
- Adressiert für sich genommen nicht das Problem, auf das SSLCrtSrv abzielt: „einer Flotte unabhängig administrierter Hosts kontrollierten, authentifizierten Zugriff auf bestimmte *öffentliche* Zertifikate zu geben“ - es ist ein anderes Tool für eine andere (interne Vertrauens-)Hälfte der gesamten Zertifikatslandschaft und wird oft *zusätzlich zu* einer Lösung mit öffentlicher CA eingesetzt statt an deren Stelle.

**Chancen**
- Internes TLS zwischen Diensten, Service Meshes, VPN-/Geräteidentität - überall dort, wo den Zertifikaten tatsächlich nie öffentlich vertraut werden soll.

**Risiken**
- Wer „wir brauchen eine interne PKI“ mit „wir brauchen ein Flottenmanagement für öffentliche Zertifikate“ verwechselt, wählt für die Hälfte der tatsächlichen Anforderungen das falsche Tool - viele Organisationen brauchen am Ende beides für unterschiedliche Zwecke, nicht das eine statt des anderen.

### 1.6. Klassische manuelle Ausstellung und Verteilung

Die Ausgangslage vor der Automatisierung: Ein Mensch erzeugt einen CSR, erhält ein Zertifikat von einer öffentlichen oder internen CA und verteilt die resultierenden Dateien manuell (E-Mail, SFTP, manuelles Kopieren).

**Stärken**
- Keinerlei Investition in Tools oder neue Infrastruktur - funktioniert mit nichts weiter als einer Geschäftsbeziehung zu einer CA und einfacher Dateiübertragung.
- Vollständige menschliche Prüfung jeder Ausstellung - ein bewusster Kontrollpunkt für Organisationen, die jedes einzelne Zertifikat von einer Person freigeben lassen möchten, statt einem automatisierten Ablauf zu vertrauen.
- Keine Abhängigkeit davon, dass die ACME-/DNS-01-Automatisierung in exotischen oder Legacy-Umgebungen, die zu keinem automatisierten Tool gut passen, korrekt funktioniert.
- Direkter Zugang zu Funktionen kommerzieller CAs (Extended Validation, Code-Signing-Zertifikate, herstellerspezifische Anforderungen), die ACME-basierte Ansätze - einschließlich SSLCrtSrv - im Allgemeinen überhaupt nicht abdecken.

**Schwächen**
- Skaliert nicht über eine Handvoll Zertifikate/Erneuerungen pro Jahr hinaus, ohne zu einer wiederkehrenden, fehleranfälligen Arbeitslast zu werden - genau der Schmerzpunkt, der die Einleitung dieses Projekts motiviert (Abschnitt 1.1 von `MANUAL.de.MD`), und der sich drastisch verschärft, während die maximalen Zertifikatslaufzeiten auf 47 Tage schrumpfen.
- Keine erzwungene Überwachung der Ablaufdaten über die Kalendererinnerungen oder Tabellen hinaus, die ein Mensch pflegt - eine verpasste Erneuerung ist ein stiller Ausfall, der nur darauf wartet, einzutreten.
- Die manuelle Übertragung von privatem Schlüsselmaterial ist selbst ein Sicherheitsproblem, wenn sie nicht sorgfältig gehandhabt wird (unverschlüsselte E-Mail, sorglos genutzte Dateifreigaben).

**Chancen**
- Sehr kleine Deployments (eine Handvoll langlebiger Zertifikate), Zertifikate, die Funktionen kommerzieller CAs benötigen, die ACME nicht bieten kann, oder eine Unternehmensrichtlinie, die tatsächlich eine menschliche Freigabe jeder Ausstellung verlangt.

**Risiken**
- In kleinem Maßstab praktikabel und in jedem darüber hinausgehenden Maßstab aktiv riskant (im Hinblick auf das Ausfallrisiko) - ein Risiko, das weiter wächst, da die Zertifikatslaufzeiten branchenweit immer weiter schrumpfen.

### 1.7. SSLCrtSrv im Vergleich

Am selben Maßstab gemessen wie die vorangegangenen Abschnitte - echte Stärken und ebenso echte, aktuelle Schwächen.

**Stärken**
- Ein dediziertes zentrales Inventar plus ein zweckgebundenes Autorisierungsmodell pro Client/pro FQDNs-Satz (Abschnitt 2.4.2/3.3) - nicht implizit durch den Besitz von DNS-/API-Zugangsdaten oder durch allgemeine CM-/Inventar-Logik.
- **Unterstützung mehrerer Clients/Kunden, die auf genau diesem Autorisierungsmodell aufbaut, statt separat angeflanscht zu sein**: Da jede Zertifikatsfreigabe eine `client_certificate_relations`-Zeile ist, die auf einen bestimmten, einzeln authentifizierten Client und einen bestimmten FQDNs-Satz beschränkt ist (Abschnitt 3.3), kann ein Server beliebig viele unabhängig administrierte Clients nebeneinander bedienen - auch solche, die einander misstrauen, wie die getrennten Kunden eines ISP -, wobei jeder Client immer nur die Zertifikate sehen oder abrufen kann, die ihm ein Administrator ausdrücklich freigegeben hat. Ein Client kann niemals einen FQDNs-Satz, für den er nicht selbst autorisiert wurde, auflisten, seinen Status abfragen oder ihn abrufen (die dreistufige Zugriffsprüfung aus Abschnitt 2.4: registriert -> bestätigt -> freigegeben), sodass nichts an diesem „Rechtesystem“ davon abhängt, dass Kunden einander vertrauen oder der Hoster jedem Kunden-Host gleichermaßen vertraut - jede Beziehung wird unabhängig bestätigt (Abschnitt 2.4.1) und ist unabhängig widerrufbar (`cltmanager.py revoke_permission`/`revoke`, Abschnitt 9.8 von `MANUAL.de.MD`), ohne den Zugriff irgendeines anderen Clients zu beeinträchtigen.
- Weder DNS-Provider- noch ACME-Account-Zugangsdaten müssen jemals den Server verlassen - Client-Hosts verfügen immer nur über ein zweckgebundenes, gegenseitig authentifiziertes Protokoll-Schlüsselpaar (Abschnitt 2.3), was direkt das Problem der Verteilung von Zugangsdaten aus 1.1 für den in Abschnitt 1.1 von `MANUAL.de.MD` beschriebenen Fall Reseller/viele unabhängige Hosts adressiert.
- Funktioniert für jeden per TCP erreichbaren Host, nicht nur für HTTP-seitige Hosts oder Hosts auf einer bestimmten Plattform (anders als 1.3/1.4).
- Funktioniert hinter NAT, mit dynamischer IP oder wenn der Host vom Server aus überhaupt nicht direkt erreichbar ist - es werden niemals eingehender Zugriff, Portweiterleitung, eine statische/dynamische DNS-Adresse oder ein VPN/Tunnel benötigt. Der Client *initiiert* die ausgehende TCP-Verbindung zum Server immer selbst (Abschnitt 2.2) - der Server verbindet sich nie mit dem Client und benötigt auch keine Route zu ihm. Das ist die Kehrseite des HTTP-01-Erreichbarkeitsproblems aus 1.1 und des Push-/Control-Node-Erreichbarkeitsproblems aus 1.2/1.3 (beide oben besprochen): Eine Box am Kundenstandort hinter Carrier-Grade-NAT, an einem Privatkunden-/dynamischen-IP-Anschluss oder hinter einer Firewall, die der Provider nicht kontrolliert, kann sich trotzdem ganz normal registrieren sowie Zertifikate anfordern und abrufen, solange sie den Server auf einem TCP-Port erreichen kann.
- Erfordert nie, dass dem Server-Betreiber SSH-, WinRM- oder irgendeine andere Form von administrativem Zugang zum Client-Host gewährt wird, anders als bei Push-basierten CM-Tools (1.2) oder einem manuellen „einloggen und installieren“-Workflow - das Einzige, was auf Client-Seite jemals installiert wird, ist `client.py` selbst und sein eigenes, eng begrenztes Protokoll-Schlüsselpaar (Abschnitt 2.3), das Zertifikate abrufen, aber nichts anderes auf diesem Host erreichen, verändern oder ausführen kann. Speziell für eine Beziehung zwischen Dienstleister und Kunde (das ISP-Szenario in Abschnitt 1.1 von `MANUAL.de.MD`) bedeutet dies, dass ein Kunde automatisierte Zertifikatsaktualisierungen erhalten kann, ohne dem Provider darüber hinaus irgendeinen weitergehenden Zugriff auf seine Systeme einzuräumen - eine direkte Antwort auf das Vertrauensproblem, auf das das Push-Modell aus 1.2 stößt.
- Funktioniert für Domains **ganz ohne öffentliche Erreichbarkeit**, nicht nur für solche hinter NAT/mit dynamischer IP - da die Ausstellung ausschließlich per DNS-01 über das CNAME-Delegationsschema erfolgt (Abschnitt 2.5.1), muss der zertifizierte Name niemals auf etwas Erreichbares auflösen oder überhaupt einen A/AAAA-Record haben. Ein rein interner Hostname (Split-Horizon-DNS, eine nur im privaten Netz gültige Adresse oder überhaupt keine außerhalb der Organisation veröffentlichte Adresse) kann trotzdem ein echtes, öffentlich vertrauenswürdiges Zertifikat erhalten, solange die delegierte Challenge-Subdomain seiner Zone selbst öffentlich auflösbar ist (der Hinweis „consequence worth stating explicitly“ in Abschnitt 2.5.1) - etwas, das auf HTTP-01/TLS-ALPN-01 basierende Ansätze (der HTTP-01-Modus aus 1.1, 1.3 und die Standard-ACME-Issuer aus 1.4) überhaupt nicht leisten können, unabhängig von NAT/Firewalls, da diese Challenge-Typen erfordern, dass sich die CA direkt mit der eigenen Adresse des Namens verbindet.
- Auch der Client selbst benötigt zum Ausführen keine erhöhten Rechte: `client.py` öffnet immer nur eine einfache ausgehende TCP-Verbindung und liest/schreibt die Pfade, auf die `--config`/`--key`/`--cert`/`--intermediate` zeigen, ohne privilegiertes Port-Binding, ohne `chown` auf einen Systembenutzer und ohne Lesen irgendeiner nur für root lesbaren Datei. Es ist lediglich *Konvention*, dass die Standardpfade für Konfiguration und Daten (`/etc/sslcrtsrv`, `/opt/sslcrtsrv`, Abschnitt 5.2 von `MANUAL.de.MD`) root-Rechte zum Anlegen erfordern - zeigen diese stattdessen auf einen Ort, der einem gewöhnlichen Benutzer gehört, läuft der gesamte Zyklus `register`/`request`/`retrieve` von Anfang bis Ende als dieser unprivilegierte Benutzer, und die abgerufenen Schlüssel-, Zertifikats- und Intermediate-Dateien landen in einem Verzeichnis, das er kontrolliert. Die Installation an ihrem endgültigen, oft privilegierten Zielort (`/etc/ssl/private/...`, ein Konfigurations-Reload des Webservers usw.) ist dann ein kleiner, separater, bewusst eng gefasster Schritt - z. B. ein als root ausgeführter Cronjob oder systemd-Timer, der nur von diesem bekannten Ablageort kopiert und den einen Dienst neu lädt, der es benötigt -, wodurch die tatsächlich netzwerkseitige, für Angreifer erreichbare Komponente (der unprivilegierte Client, der sich zu einem entfernten Server verbindet) vollständig von allem getrennt bleibt, was privilegiert genug wäre, um im Fall einer Kompromittierung eine Rolle zu spielen.
- Ein Pull-basiertes Client-Modell mit eingebautem Self-Update (Abschnitt 2.2.2) und optionalen Benachrichtigungen für Administratoren (Abschnitt 10 von `MANUAL.de.MD`) als vollwertige Funktionen, nicht separat angeflanscht.
- Spricht auch selbst das standardisierte ACME-Protokoll nach RFC 8555 (Abschnitt 2.7), nicht nur sein eigenes maßgeschneidertes - jeder handelsübliche ACME-Client (certbot, `acme.sh`, die eingebaute Unterstützung eines Routers/einer Appliance) kann Zertifikate über genau dasselbe zentrale Inventar und dasselbe Autorisierungsmodell pro Client wie oben anfordern, ohne dass `client.py` überhaupt installiert sein muss - um den Preis, dass ein menschlicher Freigabeschritt durch den Administrator an die Stelle einer echten DNS-01-/HTTP-01-Challenge-Validierung tritt (der Kompromiss aus Abschnitt 2.7.4).

**Schwächen**
- Eine deutlich neuere, weit weniger praxiserprobte Software als acme.sh, Certbot, Ansible oder cert-manager, hinter denen jeweils Jahre an Produktiveinsatz, große Communitys und umfangreiche unabhängige Sicherheitsprüfungen stehen - noch nicht als produktionsreif anzusehen, eine reale, aktuelle Einschränkung und keine Floskel.
- Führt ein völlig neues, maßgeschneidertes Netzwerkprotokoll und einen Server-Prozess ein, die betrieben und abgesichert werden müssen (Abschnitt 2.2) - zusätzliche Angriffsfläche und betriebliche Verantwortung im Vergleich zur Wiederverwendung eines bereits vertrauenswürdigen CM-Tools oder des Paketmanagers eines Hosts.
- Für die DNS-01-Automatisierung ist `crtrequest.py` derzeit nur an **PowerDNS** angebunden und damit getestet (Abschnitt 2.3.3 von `MANUAL.de.MD`) - `acme.sh` selbst unterstützt Dutzende weitere DNS-Provider-Hooks, und nichts an der Architektur von SSLCrtSrv erfordert speziell PowerDNS, aber im aktuellen Auslieferungszustand bedeutet die Nutzung eines anderen DNS-Backends, entweder PowerDNS einzuführen (möglicherweise nur für die delegierte Subzone, Abschnitt 2.5.1), `crtrequest.py` um die Unterstützung eines anderen Hooks zu erweitern oder die ACME-Automatisierung dieses Projekts gar nicht zu nutzen.
- **Keine Unterstützung für die IP-Adress-Zertifikate von Let's Encrypt** (seit Januar 2026 allgemein verfügbar): Diese werden ausschließlich per HTTP-01 oder TLS-ALPN-01 validiert - DNS-01 ist für einen IP-Identifier ausdrücklich nicht möglich, da es keinen DNS-Record gibt, der die Kontrolle über eine Adresse nachweist - und sind bewusst kurzlebig (das ACME-Profil `shortlived`, 160 Stunden / etwa 6,7 Tage, nicht die ~90 Tage, auf die die Erneuerungslogik dieses Projekts abgestimmt ist). `acme.sh` selbst unterstützt deren Ausstellung bereits (`--certificate-profile shortlived` plus Webroot-/Standalone-/TLS-ALPN-Modi), die Lücke liegt also vollständig in der eigenen Orchestrierung von `crtrequest.py`, nicht im zugrunde liegenden ACME-Client - aber es ist eine erhebliche Lücke, kein kleiner Patch: (1) `crtrequest.py` hat den DNS-01-Hook `dns_pdns` fest einprogrammiert (Abschnitt 2.3.3 von `MANUAL.de.MD`) und überhaupt keinen Codepfad für HTTP-01/TLS-ALPN-01; (2) beide dieser Challenge-Typen erfordern, dass sich die CA zum Validierungszeitpunkt direkt mit der zertifizierten Adresse verbindet, und da die Ausstellung zentral auf dem SSLCrtSrv-Server statt auf dem Ziel-Host läuft, bräuchte die Unterstützung für einen Client, der nicht der Server selbst ist, einen neuen Live-Challenge-Relay-Mechanismus über das Client/Server-Protokoll (das Ziel beantwortet in Echtzeit eine über den Server bereitgestellte Challenge) - womit speziell für diesen einen Zertifikatstyp genau die Anforderung direkter Erreichbarkeit wieder eingeführt würde, die der Rest des Designs dieses Projekts vermeiden soll (Abschnitt 1.1 von `MANUAL.de.MD` sowie die oben genannten Stärken bei NAT/internen Domains); und (3) sowohl `certificates.fqdns` als Primärschlüssel der Zeile (Abschnitt 3.2) als auch das feste Erneuerungsfenster von `crtrequest.py` von 14 Tagen vor Ablauf (Abschnitt 2.4.5) setzen langlebige, namensbasierte Zertifikate voraus - eine Laufzeit von ~6,7 Tagen bräuchte einen eigenen Identifier-Typ und einen deutlich kürzeren, nahezu kontinuierlichen Erneuerungsrhythmus, als das aktuelle Modell mit täglichem Cronjob problemlos leisten kann.
- Das oben beschriebene Autorisierungsmodell für mehrere Clients regelt den Zugriff von *Clients* auf Zertifikate, kennt aber kein entsprechendes Konzept getrennter, eingeschränkter *Administrator*-Accounts - es gibt eine einzige `clients`/`certificates`-Datenbank, und jeder, der `cltmanager.py`/`crtmanager.py`/`admintui` ausführen kann (oder direkt auf `server_config.json`/`keysrv.db` zugreifen kann, gemäß den Berechtigungen auf Betriebssystemebene in Abschnitt 2.3.5), kann jeden Client und jedes Zertifikat auf dem Server sehen und verwalten, nicht nur die eines einzelnen Kunden. Ein Reseller, der eine eingeschränkte Administration pro Kunde delegieren möchte (statt alle Kunden selbst über einen gemeinsamen Account zu administrieren), müsste dies separat aufbauen - es gibt kein eingebautes RBAC für mehrere Administratoren und keine Gruppierung nach Kunden/Tenants.
- Derzeit ein Design mit einem einzigen Server ohne eingebautes Konzept für Hochverfügbarkeit oder Clustering - ein SQLite-gestützter Einzelprozess (Abschnitt 3) ist einfach zu betreiben, ist aber ein Single Point of Failure für den Abruf von Zertifikaten und (sofern genutzt) für die Freigabe neuer Ausstellungen, anders als ein CM-Tool-basierter Ansatz ohne einen einzelnen laufenden Dienst, der ausfallen könnte, oder eine ordentlich geclusterte interne PKI.
- Derzeit keine Web-UI für die Administration, nur ein Terminal-Dashboard (Abschnitt 7 von `MANUAL.de.MD`) - eine echte Einschränkung für Organisationen, die eine browserbasierte oder delegierte Administration (ohne Shell-Zugang) wünschen.
- Eine deutlich kleinere Community und ein deutlich kleineres Ökosystem als bei allen obigen Alternativen - weniger Augen auf dem Code, keine Plugins oder Integrationen von Drittanbietern, und Support faktisch auf den/die eigenen Maintainer dieses Projekts beschränkt.

**Chancen**
- Flotten mit echtem Bedarf an zentraler Autorisierung pro Host für öffentliche, per DNS-01 ausgestellte Zertifikate, bei denen die Hosts keine DNS-/ACME-Zugangsdaten direkt vorhalten können oder sollen - ganz konkret ein ISP oder Hosting-Provider, der Zertifikate im Auftrag vieler unabhängiger, einander misstrauender Kunden-Hosts aus einem zentralen System ausstellt (Abschnitt 1.1 von `MANUAL.de.MD`) und sich dabei auf das oben beschriebene Rechtemodell pro Client/pro FQDNs stützt statt auf Infrastruktur pro Kunde, sofern PowerDNS (oder dessen Einführung für eine delegierte Subzone) akzeptabel ist oder der DNS-Hook auf den tatsächlich genutzten Provider erweitert wird.
- Insbesondere Geräte am Kundenstandort, die hinter NAT stehen, eine dynamische IP haben oder anderweitig für den Server-Betreiber nicht direkt erreichbar sind, und deren Eigentümer nicht bereit oder nicht in der Lage ist, diesem Betreiber SSH-/Admin-Zugang für den direkten Zugriff zu gewähren - eine Kombination, die den HTTP-01-Modus aus 1.1, die Push-basierten CM-Tools aus 1.2 und die manuelle/kommerzielle Verteilung (1.6) auf einen Schlag ausschließt, für die das oben beschriebene Client-Modell mit ausschließlich ausgehenden Verbindungen und ohne Admin-Zugang aber genau gebaut ist.

**Risiken**
- Es wegen seines Modells mit zentraler Autorisierung und ohne Zugangsdaten auf den Clients einzuführen und dabei sein junges Alter, sein Design mit einem einzigen Server und seine derzeit auf PowerDNS beschränkte DNS-01-Automatisierung zu unterschätzen - alle drei sind reale Einschränkungen, die man gegen die konkrete Umgebung prüfen sollte, bevor man sich gegenüber einer ausgereifteren Alternative dafür entscheidet. Damit zusammenhängend: Das Autorisierungsmodell für Zertifikate pro Client mit einer vollständigen Lösung zur Multi-Tenant-Administration zu verwechseln - es isoliert, welche *Zertifikate* ein Client erreichen kann, nicht, welche *Kunden* ein Administrator verwalten kann -, sollte man früh erkennen, falls delegierter Admin-Zugang pro Kunde tatsächlich eine Anforderung ist.

### 1.8. Zusammenfassende Vergleichstabelle

| Kriterium | Lokales acme.sh/Certbot | CM-gesteuert (Ansible usw.) | Proxy-Auto-HTTPS (Caddy/Traefik) | k8s cert-manager | Interne PKI (step-ca/Vault) | Manuell/kommerziell | SSLCrtSrv |
|---|---|---|---|---|---|---|---|
| Einrichtungsaufwand | Gering | Mittel | Sehr gering | Mittel (ohne vorhandenen Cluster: hoch) | Mittel bis hoch | Sehr gering | Mittel |
| Laufender Aufwand pro Zertifikat | Gering, aber pro Host | Gering, zentral definiert | Praktisch keiner | Praktisch keiner | Gering bis mittel | Hoch, manuell | Gering, zentral verwaltet |
| Zentrales Zertifikatsinventar | Nein | Teilweise (über CM-Repo/Inventar) | Nein | Ja (auf den Cluster beschränkt) | Ja (eigene Aufzeichnungen der CA) | Nein (nur manuelle Nachverfolgung) | Ja (Abschnitt 3) |
| Zentrales Autorisierungsmodell pro Client | Nein | Implizit (CM-/Inventar-Logik) | Nein | Namespace-/RBAC-basiert | Policy-basiert (auf CA-Seite) | Nur menschliches Urteil | Ja, dediziert (Abschnitt 2.4.2) |
| Client-Isolation für mehrere Tenants/Kunden | Nein (jeder Host mit Zugangsdaten erreicht die ganze Zone) | Abhängig vom Inventar-/Playbook-Design | Nein | Auf Namespaces beschränkt, nur clusterintern | Policy-basiert eingeschränkt (auf CA-Seite) | Nein (nur manuelles Urteil) | Ja, pro Client/pro FQDNs (Abschnitt 3.3) - allerdings keine getrennten *Admin*-Accounts pro Kunde (Abschnitt 1.7) |
| DNS-/ACME-Zugangsdaten auf jedem Client-Host | Ja (DNS-01-Modus) | Oft ja, sofern die Ausstellung nicht zentralisiert ist | Nein (der Edge hält sie) | Nein (ein Cluster-Secret hält sie) | N/A (internes Vertrauen, kein ACME) | Nein (überhaupt keine Automatisierung) | Nein (Abschnitt 2.3) |
| Funktioniert hinter NAT/mit dynamischer IP ohne eingehenden Zugriff auf das Ziel | Ja (nur DNS-01-Modus; Nein bei HTTP-01) | Nein - der Control Node benötigt eingehenden SSH-/WinRM-Zugriff auf das Ziel, sofern nicht separat ein Pull-Modus-Agent/VPN aufgebaut wird | Nein - der Edge selbst muss der eingehend erreichbare Endpunkt sein (HTTP-01/TLS-ALPN-01), sofern kein DNS-01-Plugin verwendet wird | N/A (clusterintern) | Meist ja (der Client verbindet sich zur CA/API) | N/A (Dateien werden auf anderem Weg übertragen) | Ja - der Client verbindet sich immer zum Server (Abschnitt 2.2) |
| Erfordert, dem Betreiber Admin-/SSH-Zugang zum Ziel-Host zu gewähren | Nein | Ja, für den Control Node (sofern nicht stattdessen ein Pull-Modus-Agent verwendet wird) | Nein | Nein | Nein | Nein (überhaupt kein Fernzugriff beteiligt) | Nein - nur eine eng begrenzte, zweckgebundene Protokollbeziehung (Abschnitt 2.3) |
| Das Client-/Agent-Tool selbst benötigt root-/Admin-Rechte zum Ausführen | In der Praxis meist ja - das Binden von Port 80/443 für HTTP-01 und das Schreiben in den System-Zertifikatsspeicher bzw. Reload-Hooks laufen üblicherweise als root, auch wenn der DNS-01-Modus allein dies nicht zwingend erfordert | Auf dem Ziel meist ja - CM-Tasks, die Zertifikate installieren und Dienste neu laden, laufen typischerweise mit erhöhten Rechten (z. B. Ansibles `become: true`) | Ja, damit der Edge-Prozess die Ports 80/443 binden kann (oder über `setcap`/ein privilegiertes Frontend) | N/A (clusterinterne Controller-Identität, keine Rechte auf Host-Ebene) | Unterschiedlich - der API-Aufruf selbst ist meist unprivilegiert, die Installation des Ergebnisses an einem Systemort oft nicht | Hängt ganz davon ab, wer das manuelle Kopieren durchführt | Nein - kann vollständig als unprivilegierter Benutzer laufen; nur ein optionaler, separater Schritt installiert das Ergebnis an einem privilegierten Ort (Abschnitt 1.7) |
| Funktioniert für nicht HTTP-seitige Hosts | Ja | Ja | Nein | Nein | Ja | Ja | Ja |
| Funktioniert für Domains ganz ohne öffentliche Erreichbarkeit (nur DNS-01, kein öffentlicher A/AAAA nötig) | Ja, im DNS-01-Modus | Ja, sofern die zugrunde liegende Ausstellung per DNS-01 erfolgt | Nein (nur HTTP-01/TLS-ALPN-01) | Ja, mit einem DNS-01-Issuer | N/A (privates Vertrauen, keine Validierung durch eine öffentliche CA) | Ja (ein Mensch kann ein Zertifikat für jeden Namen beantragen/erhalten, den eine CA zu validieren bereit ist) | Ja - nur DNS-01, by Design (Abschnitt 2.5.1) |
| Öffentliche IP-Adress-Zertifikate (Let's-Encrypt-Profil `shortlived`, ~6,7 Tage Laufzeit, nur HTTP-01/TLS-ALPN-01) | Ja - `acme.sh`/Certbot haben beide Unterstützung ergänzt (2025-2026) | Abhängig davon, ob das Playbook/Modul für die Option des ACME-Profils aktualisiert wurde | Zum Zeitpunkt der Erstellung je nach Tool/Version noch in aktiver Entwicklung, noch nicht einheitlich | Abhängig von der eigenen Unterstützung des konfigurierten Issuers | N/A (eine Funktion öffentlicher CAs, für eine private CA nicht anwendbar) | Möglich über jede CA bzw. jeden ACME-Client, die/der dies unterstützt | Nein - würde eine neue HTTP-01-/TLS-ALPN-01-Automatisierung, ein Live-Challenge-Relay zum entfernten Ziel und einen deutlich kürzeren Erneuerungsrhythmus benötigen (Abschnitt 1.7) |
| Öffentliches CA-Vertrauen | Ja | Ja | Ja | Ja (mit ACME-Issuer) | Nein (nur intern) | Ja | Ja |
| Unterstützung für rein internes Vertrauen | Über manuelle CA-Konfiguration | Über manuelle CA-Konfiguration | Nein | Ja (mit internem Issuer) | Ja, speziell dafür gebaut | Ja | Nein |
| Flexibilität beim DNS-Provider | Jeder von Certbot/acme.sh unterstützte Provider | Jeder vom Modul/Playbook unterstützte Provider | Jedes HTTP-01-/TLS-ALPN-01-fähige Setup | Jeder von cert-manager unterstützte Issuer | N/A | N/A | Derzeit nur PowerDNS (Abschnitt 2.3.3 von `MANUAL.de.MD`) - andere `acme.sh`-Hooks würden Codeänderungen erfordern, nicht nur Konfiguration |
| Hochverfügbarkeit / Clustering | N/A (pro Host) | N/A (pro Host) | Abhängig vom Storage-Backend des Tools | Ja (clusternativ) | Abhängig vom Deployment | N/A | Nein (einzelner Server, Abschnitt 3) |
| Reife / Community | Sehr hoch | Sehr hoch | Hoch | Hoch | Hoch | N/A (keine Tools) | Gering, aktiv entwickelt |
| Typischer bester Einsatzbereich | Einzelne Organisation, eigene DNS-Zone, kleine bis mittlere Flotte | Organisationen, die bereits auf ein CM-Tool standardisiert sind, mit gerouteter Erreichbarkeit jedes Ziels | Webdienste hinter diesem Proxy | Kubernetes-Workloads | Internes mTLS/Dienstidentität | Sehr kleiner Maßstab oder CA-spezifische Anforderungen | Reseller-/Multi-Tenant-Flotten, die zentrale Autorisierung benötigen, ohne DNS-Zugangsdaten oder Admin-Zugang zu verteilen, einschließlich Geräten am Kundenstandort hinter NAT/mit dynamischer IP |

---

---

## 2. Architektur und technisches Design

### 2.1. Komponentenübersicht und Zusammenspiel

```mermaid
flowchart TB
 subgraph Server["Server"]
        ServerProcess["Server Process"]
        SQLiteDB["SQLite DB"]
        CltManager["CltManager"]
        CrtManager["CrtManager"]
        CrtRequest["CrtRequest"]
        AcmeTool["acme.sh"]
        AdminTUI["AdminTUI"]
  end
    AcmeTool -- DNS Updates --> DNSServer["DNS Server"]
    ServerProcess <--> SQLiteDB
    CrtManager <-- Manage Certs --> SQLiteDB
    CltManager <-- Manage Clients & Permissions --> SQLiteDB
    CrtRequest <-- Request/Refresh Certs --> SQLiteDB
    Client["Client"] <-- TCP Communication --> ServerProcess
    CrtRequest -- Uses --> AcmeTool
    AdminTUI -- Calls in-process --> CltManager
    AdminTUI -- Calls in-process --> CrtManager
    AdminTUI -- Invokes via subprocess --> CrtRequest
```

Alle serverseitigen Komponenten lesen und schreiben dieselbe einzelne SQLite-Datenbank - zwischen den Tools gibt es weder eine Message Queue noch einen separaten State Store. Die Logik von `CltManager` und `CrtManager` wird direkt und in-process aufgerufen, sowohl von ihren eigenen CLIs als auch von `admintui`; `CrtRequest` wird dagegen immer als *separater Prozess* gestartet (auch aus `admintui` heraus), weil es echte, potenziell langsame ACME-/DNS-Netzwerkaufrufe ausführt und ein eigenes Logging einrichtet, das weder die Ausgabe des Aufrufers verfälschen noch dessen Event Loop blockieren soll. `ServerProcess` (der dauerhaft laufende TCP-Server) ist die einzige Komponente, mit der ein Client-Host jemals direkt kommuniziert - Clients haben keinen Zugriff auf die Datenbank, auf `acme.sh` oder auf eines der Admin-Tools.

### 2.2. Client/Server-Netzwerkprotokoll

Der Server lauscht standardmäßig auf einem einfachen TCP-Port (`listen_address`/`port`, Standard `5514`) und optional auf beliebig vielen weiteren Adress-/Port-Paaren, die über `bind_also` konfiguriert werden (`MANUAL.de.MD`, Abschnitt 5.1) - z. B. um zusätzlich auf einem reinen VPN-Interface oder einer IPv6-Adresse zu lauschen. Alle Listener verhalten sich identisch: Jede Client-Verbindung wird in einem eigenen Thread behandelt und transportiert entweder das projekteigene Binärprotokoll oder, für einen bestimmten Bootstrap-Zweck, einfaches HTTP - beide teilen sich denselben Port und werden unterschieden, indem das erste Byte der Verbindung per Peek gelesen wird, bevor über die weitere Behandlung entschieden wird.

#### 2.2.1. Eigenes Binärprotokoll

Jede Nachricht wird für die Übertragung wie folgt gerahmt (Framing):

| Feld | Größe | Inhalt |
|---|---|---|
| Verschlüsselungs-Flag | 1 Byte | `0x00` (unverschlüsselt) oder `0x01` (verschlüsselt) |
| Payload-Länge | 4 Bytes, Big-Endian | Länge der nachfolgenden Payload |
| Payload | variabel | Die eigentliche Nachricht (siehe unten) |
| Signaturlänge | 4 Bytes, Big-Endian | `0`, falls unsigniert |
| Signatur | variabel | Nur vorhanden, wenn die Signaturlänge > 0 ist |

Die Payload entsteht, indem ein Message-Dict nach JSON serialisiert, UTF-8-kodiert und mit `zlib` komprimiert wird; wurde ein öffentlicher Schlüssel des Empfängers übergeben, werden diese komprimierten Daten anschließend verschlüsselt (Abschnitt 2.3.2), bevor sie übertragen werden - andernfalls werden die komprimierten Bytes unverändert gesendet. Eine Signatur wird, sofern vorhanden, immer über die *komprimierten* Bytes berechnet (vor einer eventuellen Verschlüsselung); die Verifikation auf Empfängerseite entschlüsselt daher zuerst (falls nötig), prüft dann die Signatur gegen genau diese komprimierten, entschlüsselten Bytes und dekomprimiert erst danach.

Da das Verschlüsselungs-Flag-Byte immer `0x00` oder `0x01` ist - und eine HTTP-Request-Zeile immer mit einem großgeschriebenen ASCII-Verb beginnt (`GET`, `HEAD`, ...) - genügt ein einziges nicht konsumierendes `MSG_PEEK` auf das erste Byte, um eine neue Verbindung korrekt weiterzuleiten (Abschnitt 2.2.2).

**Größenlimits**: `receive_secure_message()` verweigert (schließt die Verbindung), statt weiterzulesen, wenn die angegebene Payload-Länge `MAX_MESSAGE_SIZE` (2 MiB) oder die angegebene Signaturlänge `MAX_SIGNATURE_SIZE` (4 KiB) überschreitet - ein Peer kann den Server also nicht mehr dazu bringen, beliebige Mengen Speicher zu puffern, nur indem er bei diesen Längen falsche Angaben macht. Unabhängig davon ist die *dekomprimierte* Größe der Payload auf `MAX_DECOMPRESSED_MESSAGE_SIZE` (2 MiB) begrenzt, egal wie klein die komprimierten Daten auf der Leitung waren - das Kompressionsverhältnis von zlib kann 1000:1 übersteigen, sodass ein Limit allein für die übertragene Größe nicht verhindern würde, dass eine kleine, stark komprimierbare Payload zu einer viel größeren Allokation dekomprimiert wird (eine „Decompression Bomb“). Alle drei Limits sind im Verhältnis zum realen Datenverkehr bewusst großzügig bemessen (die größte legitime Nachricht ist der PEM-Text aus Schlüssel, Zertifikat und Intermediate-Kette in einer `retrieve`-Antwort, typischerweise deutlich unter 100 KB) - sie sollen den Worst Case begrenzen, nicht den normalen Betrieb überwachen.

**Durchgerechnetes Beispiel - Anatomie einer Nachricht auf der Leitung.** Gesendet wird `{"type": "status", "status": "ok"}`, signiert, aber nicht verschlüsselt (an `send_secure_message()` wurde kein öffentlicher Schlüssel des Empfängers übergeben):

| Offset | Größe | Feld | Wert in diesem Beispiel |
|---|---|---|---|
| 0 | 1 Byte | Verschlüsselungs-Flag | `0x00` |
| 1 | 4 Bytes | Payload-Länge (Big-Endian) | Länge von `zlib.compress(json.dumps(message).encode('utf-8'))` in Bytes - im Folgenden *N* |
| 5 | *N* Bytes | Payload | das zlib-komprimierte JSON, unverändert gesendet, da kein Empfängerschlüssel vorliegt |
| 5+*N* | 4 Bytes | Signaturlänge (Big-Endian) | `256` - eine RSA-2048-PSS-Signatur ist immer genau `key_size / 8` Bytes lang |
| 9+*N* | 256 Bytes | Signatur | RSA-PSS(SHA-256), berechnet über dieselben *N* komprimierten Bytes ab Offset 5 |

Wäre zusätzlich ein öffentlicher Schlüssel des Empfängers übergeben worden, stünde ab Offset 5 stattdessen ein 256 Byte langer, per RSA-OAEP verschlüsselter Fernet-Schlüssel, gefolgt vom Fernet-verschlüsselten komprimierten JSON (Abschnitt 2.3.2); das Feld für die Payload-Länge umfasst diese gesamte Verkettung. Die Signatur wird immer über die reinen komprimierten Bytes *vor* diesem Verschlüsselungsschritt berechnet (niemals über den Ciphertext), weshalb die Verifikation auf Empfängerseite zuerst entschlüsselt, dann verifiziert und dann dekomprimiert (Reihenfolge gemäß Abschnitt 2.3.2).

**Eine Annahme zum Framing, die ausdrücklich erwähnt werden sollte**: Die beiden oben genannten 4-Byte-Längenpräfixfelder und das 1-Byte-Verschlüsselungs-Flag werden jeweils mit einem einzigen `sock.recv(n)`-Aufruf gelesen statt mit einer Schleife, die so lange sammelt, bis genau `n` Bytes angekommen sind - anders als die direkt darauf folgenden Payload- und Signaturdaten, die *korrekt* in einer Schleife gelesen werden. `socket.recv(n)` auf einem TCP-Stream garantiert immer nur, *bis zu* `n` Bytes zurückzugeben, nicht genau `n`; ein Short Read bei einem dieser drei Felder verfälscht stillschweigend die geparste Länge, statt einen Fehler auszulösen, und bringt das Framing der restlichen Verbindung aus dem Takt. Dies ist als bekannte Einschränkung in `issue.md` erfasst, zusammen mit der spiegelbildlichen Lücke auf der Sendeseite (`send_secure_message()` verwendet für jedes Feld `sock.send()` statt `sock.sendall()`, sodass ein partielles Schreiben unter Backpressure ebenfalls unbemerkt bleibt). Auf einer intakten Loopback-/LAN-Verbindung, bei der der Kernel einen kleinen Schreibvorgang in der Regel vollständig in einem `recv()`-Aufruf zurückliefert, dürfte sich beides kaum bemerkbar machen; dennoch sind beides echte Lücken in der Robustheit des Protokolls gegenüber einem langsamen/verlustbehafteten Netzwerkpfad oder einem gezielt böswilligen Peer.

#### 2.2.2. HTTP-Piggyback-Protokoll (Auslieferung der Client-Pakete)

Ein brandneuer Host hat noch keine Schlüssel und kein Registration Secret und kann daher das oben beschriebene authentifizierte Protokoll nicht nutzen, um sein eigenes Installationspaket abzurufen - genau dieses Bootstrapping-Problem soll dieser Mechanismus lösen. `Server.handle_client()` liest per Peek das erste Byte jeder neuen Verbindung; ist es ein ASCII-Buchstabe, wird die Verbindung statt an das Binärprotokoll an einen minimalen, selbst geschriebenen HTTP/1.1-Handler übergeben. Dieser Handler ist bewusst einfach gehalten: nur GET, kein Keep-Alive, keine `Range`-Unterstützung und vollständig ohne Authentifizierung (ein Installationspaket enthält nichts Sensibles).

Drei Routen werden erkannt:

| Route | Antwort |
|---|---|
| `GET /client-packages` | JSON-Katalog: `{"packages": {name: {"version", "description"}}}` (lässt den lokalen Dateisystempfad jedes Eintrags bewusst weg) |
| `GET /client-package/<name>` | Die Paketdatei selbst, als `Content-Disposition: attachment`, sofern `<name>` einem konfigurierten Paket mit lesbarer Datei entspricht |
| `GET /list` | Eine Hilfeseite im Klartext: derselbe Katalog in menschenlesbarer Form, plus der `curl`-Befehl zum Herunterladen per Name |

Jeder andere Pfad - einschließlich eines nicht konfigurierten oder falsch geschriebenen Paketnamens unter `/client-package/` - erhält `401 Unauthorized` mit dem Body `Authentication needed` und zählt für das Abuse-Tracking dieser Quell-IP (Abschnitt 2.2.2.1). Bei einem Tippfehler gibt es keine selbstkorrigierende Übersicht. Ein `/client-package/<name>`, das ein tatsächlich existierendes, *konfiguriertes* Paket benennt, dessen Datei lediglich auf der Festplatte fehlt, wird stattdessen als serverseitige Fehlkonfiguration behandelt (`500`) und nicht als Missbrauch gezählt - das ist nicht die Schuld des Anfragenden. Eine erkannte Route, die mit einer anderen Methode als `GET` angefragt wird, erhält `405` und wird ebenfalls nicht gezählt.

Die verfügbaren Pakete werden über ein oder mehrere Argumente `--client-package NAME:PATH:VERSION[:DESCRIPTION]` für `scs-server init` konfiguriert (`MANUAL.de.MD`, Abschnitt 6.1) und in der Map `client_packages` in `server_config.json` gespeichert. `client.py update` (`MANUAL.de.MD`, Abschnitt 6.2) ist der Konsument auf der Gegenseite: Es fragt den JSON-Katalog ab, vergleicht die Version des Servers für ein benanntes Paket mit der eigenen (`sslcrtsrv.__version__`) und lädt bzw. installiert nur dann, wenn die Version des Servers neuer ist. `client.py listpackages` fragt denselben Katalog ab, nur um ihn anzuzeigen - Name/Version/Beschreibung, kein Download.

**Automatische Erkennung des Pakettyps**: Die eigenen `.deb`-/Tarball-Builds von `sslcrtsrv` sind architekturunabhängig (`Architecture: all`, ein einziger `-generic`-Tarball) - es gibt also keine echte CPU-Architektur zu erkennen. Stattdessen bettet jeder Build eine kleine Markerdatei `PACKAGE_TYPE` (`deb`, `rpm`, `tarball` oder `windows`) direkt in das installierte Paketverzeichnis `sslcrtsrv` ein, neben `__init__.py` - beim `.deb` geschrieben von `override_dh_auto_install` in `debian/rules`, beim RPM vom `%install` der Spec, beim Tarball von `build-tarballs.py` und von `packaging/windows/build_windows.py` in das PyInstaller-Bundle (`_internal\sslcrtsrv\PACKAGE_TYPE`). Im Git-Quellbaum selbst ist sie nie vorhanden, sodass ein Entwicklungs-Checkout bzw. eine Editable-Installation korrekterweise keine hat. `detect_package_type()` in `common/client_utils.py` liest sie zur Laufzeit aus (`None`, falls nicht vorhanden/nicht lesbar - es wird nie geraten).

`update` kombiniert dies mit `update_package_base` aus `client_config.json` (`MANUAL.de.MD`, Abschnitt 5.2) zum tatsächlich anzufragenden Katalognamen: `<update_package_base>-<detected type>`, z. B. Basis `sslcrtsrv-client` + erkannter Typ `deb` -> `sslcrtsrv-client-deb`. Dies ist rein eine **Namenskonvention**, für die sich ein Admin entscheidet, indem er Pakete entsprechend registriert - die Struktur des Katalog-JSON selbst bleibt unverändert (weiterhin nur `version`/`description`, kein Feld `arch`/`type`). Registrieren Sie die Pakete passend dazu (`MANUAL.de.MD`, Abschnitt 9.9):
```
scs-server init --client-package sslcrtsrv-client-deb:/path/to/sslcrtsrv-client_0.9.0-1_all.deb:0.9.0:"Debian package"
scs-server init --client-package sslcrtsrv-client-tarball:/path/to/sslcrtsrv-client-0.9.0-generic.tar.gz:0.9.0:"Generic tarball"
```
und setzen Sie `"update_package_base": "sslcrtsrv-client"` in `client_config.json`; dann wählt `scs-client update` (ganz ohne `--update-package`) bei beiden Installationsarten automatisch das richtige Paket aus. Aus demselben Grund stehen in `client_config.json` außerdem `update_package` (eine vollständige, wörtliche Überschreibung) sowie Presets für `update_command` zur Verfügung - siehe die Feldreferenz in `MANUAL.de.MD`, Abschnitt 5.2, und die vollständige Einrichtungsanleitung in `MANUAL.de.MD`, Abschnitt 9.9.

**Verbindungs-Timeout**: Jeder angenommene Socket - egal ob er sich als dieser HTTP-Handler oder als das obige Binärprotokoll herausstellt, da die Entscheidung per Peek auf demselben Socket fällt - erhält unmittelbar nach `accept()` einen Lese-Timeout von `DEFAULT_TIMEOUT` (10s). Ein Peer, der sich verbindet und dann nie fertig sendet (eine hängende Request-Zeile, eine unvollständige Protokollnachricht), wird nach Ablauf des Timeouts automatisch getrennt, statt einen Handler-Thread unbegrenzt zu blockieren. Es handelt sich um einen Timeout pro `recv()`, nicht um einen kumulativen - er beendet eine Verbindung, die vollständig verstummt, nicht aber ein sehr langsames Tröpfeln, das zwischen den Bytes knapp unter 10s bleibt.

##### 2.2.2.1. Abuse-Tracking und Sperrung von Subnetzen

Jede `401` des obigen Handlers (ein unbekannter Pfad) wird pro Quell-IP in `HttpAbuseTracker` aus `common/http_abuse_tracker.py` erfasst - eine einfache In-Memory-Instanz pro laufendem Serverprozess (nie persistiert; ein Neustart beginnt immer bei null). Dies ist bewusst auf das beschränkt, was der HTTP-Handler selbst als „falsch“ ansieht (einen nicht erkannten Pfad) - eine fehlerhafte oder nicht authentifizierte Nachricht im regulären signierten/verschlüsselten Protokoll wird hier *nicht* erfasst, da dieser Pfad bereits eigene, weitaus häufigere Ablehnungsgründe hat (ein nicht registrierter Client, eine ungültige Signatur, ...), wodurch sich dies nicht mehr von gewöhnlichem Datenverkehr unterscheiden ließe.

Eine Verbindung, die überhaupt hierher geleitet wird (ihr erstes Byte sah wie ein HTTP-Verb aus), dann aber hängen bleibt, bevor ihre Request-Zeile vollständig ist - und daher in denselben oben beschriebenen `DEFAULT_TIMEOUT` pro Verbindung läuft - zählt ebenfalls als fehlerhafter Request, genau wie ein unbekannter Pfad, statt nur protokolliert und stillschweigend verworfen zu werden. In der Praxis deckt dies nahezu jeden Weg ab, auf dem eine solche Verbindung ergebnislos enden kann: Da für die Weiterleitung hierher bereits mindestens ein echtes Byte angekommen sein musste (das per Peek gelesene Verb), wird ein unvollständiger Request, der abbricht, ohnehin als kurzer, nicht erkannter „Pfad“ gelesen und über den Zweig für unbekannte Pfade gezählt; nur der wirklich seltene Fall, dass dieses bereits per Peek gelesene Byte durch einen abrupten Verbindungs-Reset (statt eines geordneten Schließens oder eines Hängenbleibens) verworfen wird, bleibt weiterhin ungezählt.

Zustand pro Quell-IP:

1. **Sammeln** (Accumulating): Jeder fehlerhafte Request erhöht den Zähler dieser IP. Der gesamte Eintrag wird verworfen, sobald von dieser IP eine *korrekte* URL angefragt wird (eine der drei obigen Routen) oder 5 Minuten ohne weiteren fehlerhaften Request von ihr vergehen.
2. **Ausgelöst** (Triggered): Sobald entweder diese eine IP **5** fehlerhafte Requests erreicht oder die *summierte* Anzahl über alle aktuell erfassten IPs in ihrem `/24`-Subnetz 5 erreicht, wird das gesamte `/24` für 5 Minuten **vollständig** daran gehindert, sich mit dem Port des Servers zu verbinden. Durchgesetzt wird dies in der Accept-Schleife von `Server.start_server()`, unmittelbar nach `accept()` und noch bevor überhaupt eines der beiden Protokolle (HTTP oder das reguläre signierte/verschlüsselte) erkannt wird - Verbindungsversuche aus einem gesperrten Subnetz werden abgewiesen (der Socket wird angenommen und sofort ohne jede Antwort wieder geschlossen), unabhängig davon, welches Protokoll sie gesprochen hätten. Der IP-übergreifende Summen-Trigger existiert gezielt, damit ein Scan, der Adressen innerhalb eines `/24` durchrotiert, die Schwelle nicht umgehen kann, indem er nie eine IP wiederholt.
3. **Bewährungsphase** (Probation), für 30 Minuten nach Ablauf dieser Sperre: Jede IP, die zum auslösenden Subnetz gehörte, bleibt erfasst; ein *einziger* weiterer fehlerhafter Request von einer davon löst sofort eine erneute 5-minütige Sperre aus und startet dieses 30-Minuten-Fenster ab dem Zeitstempel dieses neuen Requests neu (nicht ab dem ursprünglichen) - ein Subnetz, das weiterhin auffällt, selbst langsam, wird also nie „vergessen“; das geschieht nur bei einem, das volle 30 Minuten am Stück ruhig bleibt.

Nichts davon ist derzeit konfigurierbar - die Schwellenwerte und Zeitdauern sind Konstanten des Moduls (`BAD_REQUEST_THRESHOLD=5`, `BLOCK_SECONDS=300`, `INACTIVITY_CLEAR_SECONDS=300`, `PROBATION_SECONDS=1800`).

#### 2.2.3. Nachrichtentypen und Austauschabläufe

Jede Nachricht ist ein JSON-Objekt mit einem Feld `type`: `register`, `status`, `listcerts`, `request`, `response` oder `congestion`. Eine `request`-Nachricht enthält zusätzlich einen `request_type`:

| `request_type` | Zweck |
|---|---|
| `certificates` (Plural) | Meldet Interesse an einem neuen FQDNs-Set an - legt eine ausstehende (`status=0`) Zeile in `client_certificate_relations` an, falls noch keine existiert. Dies sendet `client.py request`. |
| `certificate` / `info` | Schreibgeschützte Metadaten (Gültigkeitsdaten, Provider, welche Teile vorhanden sind) für ein bereits autorisiertes (`status=1`), bereits ausgestelltes FQDNs-Set. |
| `retrieve` | Die eigentlichen Schlüssel-, Zertifikats- und Intermediate-Daten für ein bereits autorisiertes, bereits ausgestelltes FQDNs-Set - der private Schlüssel wird erst in diesem Moment aus der At-Rest-Speicherung (Abschnitt 2.3.3) entschlüsselt und wird ausschließlich verschlüsselt für genau diese eine Antwort übertragen. |
| `listcerts` | Jedes FQDNs-Set, für das der anfragende Client aktuell autorisiert ist (`status=1`), mit Gültigkeitsinformationen. |
| `version` | Keine Autorisierung über eine gültige Signatur hinaus erforderlich - liefert die `sslcrtsrv`-Version des Servers zurück. Dies sendet `client.py checkversion` (`MANUAL.de.MD`, Abschnitt 6.2). |

**Versionsankündigung**: Jede `register`-/`request`-Nachricht des Clients enthält ein Feld `client_version` (die eigene `sslcrtsrv.__version__` des Clients), und jede `response` des Servers enthält ein Feld `server_version` - beide werden automatisch von den Konstruktoren in `common/message_utils.py` hinzugefügt, unabhängig davon, welcher konkrete Nachrichtentyp gesendet wird. Der Server speichert die zuletzt gemeldete Version des Clients in `clients.client_version` (aktualisiert bei jeder erfolgreich verifizierten Nachricht, nicht nur bei der Registrierung - sichtbar in `cltmanager.py listall` bzw. im Tab „Clients“ von admintui), und `client.py checkversion` nutzt die `server_version` einer beliebigen Antwort für den Vergleich mit der eigenen Version, ohne über den obigen `version`-Request hinaus einen eigenen Round Trip zu benötigen. Dies ist rein informativ und keine Aushandlung der Protokollversion - die Versionsfelder selbst steuern nichts. Unabhängig davon erfordert jeder Request versionsunabhängig eine gültige Nonce bzw. einen gültigen Zeitstempel (Abschnitt 2.3.6, Punkt 3); die tatsächliche Interoperabilität zwischen Versionen hängt also davon ab, nicht hiervon. Kurz gesagt: Ältere Clients *können* mit neueren Servern funktionieren, allerdings können in Releases Breaking Changes auftreten.

Die Registrierung ist ein Sonderfall, der vollständig außerhalb dieses Request/Response-Schemas behandelt wird: Eine `register`-Nachricht enthält die `client_id` des Clients, seinen öffentlichen Schlüssel (als PEM) und ein Tripel aus Nonce, Zeitstempel und Proof (Abschnitt 2.3.4). Anders als jede andere Nachricht wird sie auf Transportebene vollständig unsigniert und unverschlüsselt gesendet und empfangen - der Server hat für diesen Client noch keinen öffentlichen Schlüssel hinterlegt, gegen den er eine Signatur prüfen könnte, und der Client hat beim Erstkontakt ebenfalls noch keinen öffentlichen Schlüssel des Servers. Die Authentizität ergibt sich hier ausschließlich aus dem Registration Proof, nicht aus dem Envelope. Jede Nachricht *nach* einer erfolgreichen Registrierung ist sowohl signiert (mit dem privaten Schlüssel des Absenders) als auch verschlüsselt (für den öffentlichen Schlüssel des Empfängers); serverseitig wird der öffentliche Schlüssel des Absenders anhand der in der Nachricht selbst enthaltenen `client_id` aus der Tabelle `clients` nachgeschlagen - einem inline mitgelieferten Schlüssel in der Nachricht eines bereits registrierten Clients wird nie vertraut.

**Hinweis zur Retry-/Congestion-Behandlung:** `common/network_utils.py` definiert außerdem einen Nachrichtentyp `congestion`, einen clientseitigen Handler dafür (`handle_congestion_response`) und einen generischen Helper `retry_with_backoff`. Zum Zeitpunkt der Erstellung dieses Dokuments sendet `server.py` jedoch nie tatsächlich eine Congestion-Antwort (es ist kein lastabhängiges Throttling implementiert), und keiner der beiden Helper wird von irgendeiner anderen Stelle im Code aufgerufen - ein fehlgeschlagenes Senden oder Empfangen liefert dem Aufrufer einfach `None`/`False` zurück, ohne eingebauten automatischen Retry. Alles, was heute Retry-Verhalten benötigt (z. B. ein Cronjob, der `client.py retrieve` aufruft), muss dieses selbst implementieren.

#### 2.2.4. Nachrichtenschemata und Feldreferenz

Jede Nachricht ist ein JSON-Objekt (vor Komprimierung/Verschlüsselung - Abschnitt 2.2.1). Dieser Abschnitt beschreibt Feld für Feld den konkreten Aufbau jeder Nachricht, so wie sie tatsächlich von `common/message_utils.py` erzeugt und von `common/server_utils.py`/`common/client_utils.py` verarbeitet wird - nützlich sowohl für das Troubleshooting anhand eines Packet Captures als auch, um genau zu verstehen, was ein Angreifer auf der Leitung sehen oder beeinflussen kann und was nicht.

**`register`** (Client -> Server, unsigniert/unverschlüsselt gesendet - Abschnitt 2.3.4 erklärt, warum dies dennoch sicher ist):

```json
{
  "type": "register",
  "client_id": "web01.example.com",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "nonce": "5f2e...  (32 hex chars - REGISTRATION_NONCE_BYTES=16 random bytes)",
  "timestamp": "1780000000",
  "registration_proof": "a1b2...  (64 hex chars - HMAC-SHA256 hex digest)",
  "client_version": "0.8.2"
}
```

Die Antwort ist, wie jede andere Antwort in diesem Protokoll, in den unten gezeigten generischen Response-Envelope verpackt - beachten Sie `server_version`, das unabhängig vom Typ in jeder Antwort enthalten ist (siehe den obigen Hinweis zur Versionsankündigung):

```json
{"type": "response", "response_type": "register", "success": true, "server_version": "0.8.2",
 "data": {"message": "Registration successful", "server_public_key": "-----BEGIN PUBLIC KEY-----\n...\n"}}
```

`server_public_key` ist nur bei Erfolg vorhanden; das `data` einer Fehlerantwort enthält lediglich eine menschenlesbare `message` (für die meisten Ablehnungsgründe bewusst allgemein gehalten - Abschnitt 2.3.4/2.3.6 - damit ein fehlgeschlagener Registrierungsversuch nicht verrät, *warum* er fehlgeschlagen ist).

**`request`** (Client -> Server, nach der Registrierung immer signiert und verschlüsselt): eine einheitliche Envelope-Struktur, `{"type": "request", "request_type": "...", "client_version": "...", "nonce": "...", "timestamp": "...", "data": {...}}` (`client_version`/`nonce`/`timestamp` sind Felder der obersten Ebene neben `request_type` und nicht in `data` verschachtelt) - `nonce`/`timestamp` sind bei jedem Request Pflicht und werden vor jeder typspezifischen Verarbeitung geprüft (Abschnitt 2.3.6, Punkt 3); diese Struktur deckt fünf verschiedene Operationen ab:

| `request_type` | `data`-Felder | Zweck |
|---|---|---|
| `certificates` (Plural) | `client_id`, `domains` (kommagetrennte, sortierte FQDNs), optional `csr` (PEM, Abschnitt 2.4.6) und `reissue` (`now`/`at_renewal`) | Meldet Interesse an einem neuen FQDNs-Set an (`client.py request`) |
| `certificate` (Singular) | `client_id`, `fqdns` | Schreibgeschützte Metadaten für ein bereits autorisiertes, bereits ausgestelltes FQDNs-Set |
| `info` | `client_id`, `fqdns` | Derzeit identisch mit `certificate` - ein separater `request_type`, der aus Gründen der CLI-Ergonomie von `client.py` getrennt gehalten wird |
| `retrieve` | `client_id`, `fqdns` | Die eigentlichen Schlüssel-, Zertifikats- und Intermediate-Daten |
| `listcerts` | `client_id` | Jedes FQDNs-Set, für das dieser Client aktuell eine aktive Berechtigung besitzt |
| `version` | `client_id` | Nichts über `server_version` im Response-Envelope selbst hinaus - `client.py checkversion` |

Alle diese Antworten teilen sich denselben Envelope, `{"type": "response", "response_type": "<request_type>", "success": bool, "server_version": "...", "data": {...}}`; bei einem Fehler ist `data` lediglich `{"message": "..."}`, bei Erfolg:

```json
// response_type == "certificate" / "info"
{"certificate": {"fqdns": "...", "validity_end_date": "...", "format": "PEM", "certifier": "Unknown",
                 "key_present": true, "cert_present": true, "intermediate_present": true,
                 "parts_present": ["key", "certificate", "intermediate"], "id": "..."}}

// response_type == "retrieve"
{"fqdns": "...", "key_present": true, "cert_present": true, "intermediate_present": true,
 "key": "-----BEGIN PRIVATE KEY-----\n...\n", "cert": "-----BEGIN CERTIFICATE-----\n...\n",
 "intermediate": "-----BEGIN CERTIFICATE-----\n...\n"}

// response_type == "listcerts"
{"certificates": [{"name": "web01.example.com,www.example.com", "valid_from": "...", "valid_to": "..."}, ...]}
```

`key` ist das einzige Feld im gesamten Protokoll, das jemals privates Schlüsselmaterial transportiert - es existiert nur in einer erfolgreichen `retrieve`-Antwort, wird genau in dem Moment, in dem diese Antwort erstellt wird, aus der At-Rest-Speicherung (Abschnitt 2.3.3) entschlüsselt und bleibt in entschlüsselter Form nirgends über dieses Antwortobjekt hinaus erhalten, abgesehen von dem, was der Client selbst auf die Festplatte schreibt (Abschnitt 2.4.4 - die Schlüsseldatei wird nur für den Eigentümer lesbar geschrieben, `0600`).

**Felder des CSR-Modus** (Abschnitt 2.4.6): Eine `certificates`-Anfrage mit `csr` wird mit `key_mode: "client"`, `csr_key_fingerprint` und `reissue` beantwortet - ein Server, der `csr` ignoriert, sendet kein `key_mode`, und `client.py` wertet das als Fehler. Einträge von `certificate`/`info`/`listcerts` sowie `retrieve`-Antworten enthalten `key_mode` (`"server"` oder `"client"`). Für eine Relation im Client-Modus liefert `retrieve` das eigene Zertifikat und die Kette des Clients mit `key: null`, `key_present: false` und `cert_key_fingerprint` (SHA-256 der DER-SubjectPublicKeyInfo des Zertifikats), anhand dessen der Client seinen passenden lokalen Schlüssel auswählt.

**Eine überholte Nachrichtenstruktur, die man kennen sollte**: `common/message_utils.py` definiert außerdem ein eigenständiges `MSG_LISTCERTS`/`create_listcerts_message()`, das eine nackte `{"type": "listcerts"}`-Nachricht erzeugt (ohne `request`/`request_type`-Wrapper). Nichts in dieser Codebasis sendet diese Struktur tatsächlich - `Client.list_certificates()` verwendet stattdessen die `request`/`listcerts`-Form aus der obigen Tabelle - und `Server.process_message()` würde eine echte `{"type": "listcerts"}`-Nachricht als unbekannten Top-Level-Typ sofort ablehnen, falls doch einmal etwas eine solche senden sollte. Dies ist hier nur dokumentiert, damit ein Packet Capture (oder eine künftige Integration) nicht durch die ungenutzte Konstante in die Irre geführt wird; siehe `issue.md`.

**`response`**, **`congestion`**: oben bereits inline behandelt (jede `response` ist der in diesem Abschnitt durchgehend gezeigte generische Envelope; die Struktur `{"type": "congestion", "delay": <seconds>}` von `congestion` ist definiert, wird aber von `server.py` derzeit nie tatsächlich gesendet - siehe den Hinweis zur Retry-/Congestion-Behandlung in Abschnitt 2.2.3).

### 2.3. Verschlüsselungs- und Sicherheitsmodell

#### 2.3.1. Identitäts-Schlüsselpaar des Servers

Der Server erzeugt beim ersten Aufruf von `scs-server init` sein eigenes RSA-2048-Schlüsselpaar (öffentlicher Exponent 65537) und speichert beide Hälften als PEM-Strings direkt in `server_config.json` - nicht als separate Schlüsseldateien. Dieses Schlüsselpaar dient ausschließlich als Identität im Netzwerkprotokoll: Es authentifiziert den Server gegenüber den Clients und ermöglicht es den Clients, Nachrichten so zu verschlüsseln, dass nur der Server sie lesen kann. Es ist vollständig getrennt von dem in Abschnitt 2.3.3 beschriebenen Schlüsselpaar für die Datenbankverschlüsselung und steht in keiner Beziehung zu diesem. Jeder Client erzeugt bei `client.py init` unabhängig davon sein eigenes, ebenso separates RSA-2048-Schlüsselpaar, das auf dieselbe Weise in `client_config.json` gespeichert wird.

#### 2.3.2. Signierung und Verschlüsselung von Nachrichten bei der Übertragung

- **Signierung**: RSA-PSS mit SHA-256 (MGF1/SHA-256, maximale Salt-Länge), berechnet über die komprimierten, aber unverschlüsselten Nachrichtenbytes.
- **Verschlüsselung**: ein hybrides Verfahren. Ein frischer symmetrischer Schlüssel pro Nachricht (`cryptography.fernet.Fernet`, d. h. AES-128-CBC mit einem HMAC-SHA256-Integritäts-Tag) verschlüsselt den eigentlichen komprimierten Payload; dieser einmalige Fernet-Schlüssel wird seinerseits mit RSA-OAEP(SHA-256) für den öffentlichen Schlüssel des Empfängers verschlüsselt. Der übertragene Payload besteht schlicht aus dem 256 Byte langen, RSA-verschlüsselten Schlüssel, gefolgt vom Fernet-Ciphertext.

In der Praxis bedeutet das, dass jede nach der Registrierung ausgetauschte Nachricht Ende-zu-Ende sowohl authentifiziert als auch vertraulich ist, unabhängig davon, über welchen Netzwerkpfad sie übertragen wird - das Protokoll verwendet oder benötigt kein TLS auf dem Socket selbst.

Dies ist eine harte Garantie, nicht nur eine Voreinstellung: `send_secure_message()`/`receive_secure_message()` in `network_utils.py` unterstützen Signierung/Verschlüsselung nur deshalb auf Basis einzelner Nachrichten, weil der *Registrierungs*-Handshake tatsächlich noch keine Schlüssel zur Verfügung hat (Abschnitt 2.2.3) - jeder andere Aufrufer auf Client- und Serverseite, der nicht genau dieser eine Handshake ist, verweigert jedoch den Dienst vollständig, statt stillschweigend eine schwächere Nachricht zu senden oder anzunehmen, falls der benötigte Schlüssel jemals fehlt. Auf dem Client übernimmt dies `Client._require_secure_channel()`, das geprüft wird, bevor `list`/`request`/`info`/`retrieve` den Socket überhaupt berühren; auf dem Server weigert sich `handle_client()` ausdrücklich, eine Antwort, die keine Registrierungsantwort ist, zu senden, wenn der öffentliche Schlüssel eines Clients nicht aufgelöst wurde. (Ein realer Bug genau dieser Art - der Client lud den bei ihm hinterlegten öffentlichen Schlüssel des Servers nie tatsächlich, wodurch jeder Request nach der Registrierung stillschweigend zu unverschlüsselt und unverifiziert herabgestuft wurde - wurde gefunden und behoben; siehe `issue.md`.)

#### 2.3.3. Verschlüsselung der Datenbank im Ruhezustand

Nur die Spalte `certificates.private_key` wird überhaupt verschlüsselt gespeichert; `public_key` und `intermediates` werden als reines PEM gespeichert, da sie nicht sensibel sind. Die Verschlüsselung verwendet ein **drittes, dediziertes Schlüsselpaar** - getrennt von allen Identitäts-Schlüsselpaaren von Clients und Server -, das einmalig über `crtmanager.py init-db-key` erzeugt wird. Zum *Verschlüsseln* eines privaten Schlüssels für die Speicherung wird immer nur die öffentliche Hälfte benötigt (dies erledigen `crtmanager.py addlocal`/`update` sowie `crtrequest.py` direkt nach einer erfolgreichen Ausstellung durch `acme.sh`), sodass ein Prozess, der ausschließlich Zertifikate schreibt, die private Hälfte überhaupt nie benötigt. Nur `server.py` benötigt die private Hälfte, und zwar nur genau in dem Moment, in dem ein bestätigter, berechtigter Client ein Zertifikat abruft - der entschlüsselte Wert wird nie persistiert, sondern nur gesendet. Im CSR-Modus (Abschnitt 2.4.6) speichert der Server überhaupt keinen privaten Schlüssel: `client_certificate_relations` enthält nur den CSR und das ausgestellte Zertifikat.

Der gespeicherte Ciphertext besteht aus dem wörtlichen Präfix `ENC1:`, gefolgt von Base64 desselben hybriden RSA+Fernet-Envelopes, der in Abschnitt 2.3.2 beschrieben ist. Anhand dieses Präfixes lassen sich bereits verschlüsselte Zeilen und noch nicht migrierte Legacy-Klartextzeilen (aus der Zeit vor dieser Funktion) unterscheiden, ohne dass dafür überhaupt der Schlüssel benötigt wird; `crtmanager.py migrate-encrypt-keys` (auch über den Tab „Maintenance“ von `admintui` erreichbar) führt diese einmalige Migration durch. Ist das Schlüsselpaar für die Datenbankverschlüsselung noch nicht eingerichtet, schlägt jede Operation, die einen privaten Schlüssel ver- oder entschlüsseln müsste, sofort mit einer klaren Fehlermeldung fehl, die auf `init-db-key` verweist, statt einen Schlüssel stillschweigend im Klartext zu speichern oder auszuliefern.

#### 2.3.4. Registration Secret und Anti-Replay-Schutz

Ein einzelnes gemeinsames Secret (`registration_secret` in `server_config.json`) muss von jedem Client nachweislich gekannt werden, bevor der Server dessen Registrierung akzeptiert. Es wird von `scs-server init` automatisch erzeugt (und einmalig ausgegeben), sofern es nicht explizit angegeben wird, und muss den Administratoren der Clients über einen separaten Kanal (out-of-band) übermittelt werden.

Das Secret selbst wird nie übertragen. Stattdessen berechnet der Client einen HMAC-SHA256-„Registrierungsnachweis“ über `client_id|public_key_pem|nonce|timestamp`, mit dem Secret als Schlüssel; der Server berechnet denselben Wert unabhängig davon neu und vergleicht ihn (in konstanter Zeit) mit dem, was der Client gesendet hat. Die Bindung des Nachweises an eine frische, zufällige Nonce und den aktuellen Unix-Timestamp verhindert einfache Replay-Angriffe: Der Server lehnt jeden Timestamp ab, der mehr als `REGISTRATION_TIMESTAMP_WINDOW_SECONDS` (standardmäßig 300 Sekunden) von seiner eigenen Uhr abweicht, und protokolliert zusätzlich jede Nonce, die er jemals akzeptiert hat (die Tabelle `used_nonces`, Abschnitt 3.4 - gemeinsam genutzt mit der Anti-Replay-Prüfung jedes allgemeinen Requests, Abschnitt 2.3.6 Punkt 3), sodass exakt dieselbe Nonce niemals ein zweites Mal verbraucht werden kann, auch nicht innerhalb dieses Zeitfensters.

Die Bestätigung einer Registrierung (`cltmanager.py confirm`) ist ein bewusst separater, menschlicher Schritt: Eine erfolgreiche Registrierung beweist nur, dass der Client das gemeinsame Secret kannte, nicht aber, dass sein Administrator derjenige ist, der er zu sein vorgibt. Die Registrierungsantwort gibt die Fingerprints der öffentlichen Schlüssel von Client und Server gerade deshalb aus, damit ein Administrator sie vor der Bestätigung über einen separaten Kanal prüfen kann - als Schutz gegen ein Secret, das an die falsche Partei gelangt ist oder von ihr erraten wurde.

**Fingerprints werden als Wörter dargestellt, nicht nur als Hex.** Überall dort, wo ein Fingerprint für diesen Out-of-band-Vergleich angezeigt wird - in der Konsolenausgabe von `client.py register`, bei `cltmanager.py confirm` und in den Tabs „Onboarding“/„Clients“ von admintui -, wird er als nummerierte Folge von 32 kurzen, gebräuchlichen Wörtern ausgegeben (`common/fingerprint_words.py`, ein Wort pro Byte des 32 Byte langen SHA-256-Digests, z. B. `1:acorn  2:maple  3:otter ...`), wobei der rohe Hex-Wert darunter erhalten bleibt, für alle, die Byte für Byte vergleichen oder ihn in ein anderes Tool einfügen möchten. 32 einfache Wörter zu lesen oder zu vergleichen - insbesondere laut am Telefon, dem Vergleichskanal, den dieser Abschnitt ohnehin empfiehlt - ist weit weniger fehleranfällig als 64 Hex-Ziffern, bei denen ein falsch verstandenes „b“ statt „d“ oder „1“ statt „7“ leicht übersehen wird; die Wortliste stellt den gesamten Fingerprint verlustfrei dar (niemals gekürzt) und bietet daher exakt dieselbe Sicherheitsgarantie wie der Vergleich des vollständigen Hex-Werts, nur in einer Form, die ein Mensch sehr viel seltener falsch liest.

#### 2.3.5. Berechtigungsmodell für Dateien und Verzeichnisse

Zwei Basispfade enthalten alles: `/etc/sslcrtsrv` (Konfiguration und Schlüssel, überschreibbar) und `/opt/sslcrtsrv` (Laufzeitdaten - die Datenbank und das eigene `acme.sh`-Arbeitsverzeichnis jedes Zertifikats, ebenfalls überschreibbar). Das Standard-Berechtigungsmodell ist strikt auf den Eigentümer beschränkt: Verzeichnisse `0700`, Dateien `0600` - dies verwendet der Client immer für seine eigene Konfiguration, da sie den privaten Schlüssel des Clients enthält und sonst nichts darauf zugreifen muss.

Einige wenige serverseitige Pfade (`server_config.json`, `keysrv.db`, die Daten- und Log-Verzeichnisse und die *öffentliche* Hälfte des Schlüsselpaars für die Datenbankverschlüsselung) verwenden stattdessen einen weiter gefassten, gruppenweit geteilten Modus (Verzeichnisse `0750`/`0770`, Dateien `0660`), damit ein separater Prozess, der unter einem anderen Unix-Account, aber in derselben Unix-Gruppe läuft, sie ebenfalls lesen und schreiben kann. Das Erweitern der Modus-Bits allein bewirkt für sich genommen nichts - es hat erst dann eine Wirkung, wenn beide Accounts tatsächlich eine gemeinsame Gruppe haben. Die *private* Hälfte des Schlüsselpaars für die Datenbankverschlüsselung ist die einzige Ausnahme, die in jedem Fall strikt auf den Eigentümer beschränkt bleibt (`sslcrtsrv`, `0600`): Nur die Server-Prozesse - `scs-server` für `retrieve`, `scs-acme-server` für die Zugangsdaten des External Account Binding - sollten jemals etwas entschlüsseln, das damit gespeichert wurde.

**Windows-Client.** Windows ignoriert die Modus-Bits (`chmod` schaltet nur den Schreibschutz um), daher setzen `restrict_path()`/`ensure_secure_dir()` in `common/system_utils.py` dort stattdessen eine ACL, über `icacls`: geerbte Einträge entfernt (`/inheritance:r`), Vollzugriff für SYSTEM (`S-1-5-18`), Administratoren (`S-1-5-32-544`) und den Benutzer, der den Client ausführt (SID aus `whoami /user`), und explizite Berechtigungen für Jeder, Benutzer, Authentifizierte Benutzer und ERSTELLER-BESITZER entfernt. Verzeichnisse vererben die ACL an neue Dateien (`(OI)(CI)`). Bekannte SIDs machen dies unabhängig von der Windows-Sprache. Schlägt `icacls` fehl, schlägt der Schreibvorgang fehl - ein Schlüssel bleibt nie mit der geerbten ACL des Verzeichnisses liegen. Die Standardpfade liegen unter `%ProgramData%\sslcrtsrv` (`common/platform_paths.py`); die gruppenweit geteilten Modi des Servers haben unter Windows keine Entsprechung, da dort nur der Client läuft.

**Paketierte Server verwenden zwei Dienstkonten.** `sslcrtsrv` führt die aus dem Netz erreichbaren Dienste `scs-server` und `scs-acme-server` aus; `sslcrtsrv-issuer` führt `crtrequest.py` aus und ist Mitglied der Gruppe `sslcrtsrv`. Die Trennung hält die Zugangsdaten für die DNS-API (`crtrequest_config.json`, nur `sslcrtsrv-issuer`, `0600`) und die `acme.sh`-Verzeichnisse der einzelnen Zertifikate (`cert_home_dir`, `0700`) außer Reichweite der aus dem Internet erreichbaren Prozesse: Ein kompromittierter Server-Prozess kann zwar weiterhin die Ausstellung eines Zertifikats veranlassen, da die Ausstellung dem Datenbankzustand folgt, aber nicht die DNS-Zone übernehmen. Der Schutz wirkt nur in eine Richtung - `sslcrtsrv-issuer` liest `server_config.json` samt Identitätsschlüssel des Servers über die gemeinsame Gruppe, ebenso wie jeder web_admin-Benutzer in dieser Gruppe. `/etc/sslcrtsrv` (`2750`) sowie `/opt/sslcrtsrv` und dessen `logs/` (`2770`) sind setgid, sodass Dateien, die `root` dort anlegt, die Gruppe `sslcrtsrv` erben; die Daten- und Log-Verzeichnisse sind für die Gruppe beschreibbar, weil der Issuer dort das SQLite-Journal, seine Sperre und sein Log schreibt. `crtrequest.py` wechselt zu `sslcrtsrv-issuer`, wenn es als root gestartet wird, und läuft immer mit der umask `0007`. Abschnitt 8.1 in `MANUAL.de.MD` listet Eigentümer und Modus jedes Pfads auf.

#### 2.3.6. Sicherheitsanalyse des Protokolls: Schutz vor Identitätsvortäuschung und Umgang mit fehlerhaften Eingaben

Dieser Abschnitt fasst an einer Stelle zusammen, was genau einen im Netzwerk positionierten oder bösartigen Kommunikationspartner daran hindert, sich als jemand anderes auszugeben, und was genau passiert, wenn das Protokoll etwas Unerwartetes empfängt - die beiden Bedenken, die am häufigsten gegenüber einem selbst entwickelten Binärprotokoll geäußert werden, das bewusst nicht über TLS läuft (Abschnitt 2.3.2). Nichts hier ist neu gegenüber den bereits in den Abschnitten 2.2/2.3.1-2.3.5 beschriebenen Mechanismen; es handelt sich um die Bedrohungsmodell-Sicht auf dieselben Fakten, ergänzt um eine ehrliche Aufstellung dessen, was *nicht* abgedeckt ist.

**1. Kann sich jemand als ein Client ausgeben?**

Die Identität eines Clients besteht aus seiner `client_id` plus dem RSA-Schlüsselpaar, das der Server als zu ihm gehörig hinterlegt hat. Die Registrierung einer neuen Identität (Abschnitt 2.2.3/2.3.4) erfordert die Berechnung von `HMAC-SHA256(registration_secret, client_id|public_key_pem|nonce|timestamp)` - ohne Kenntnis von `registration_secret` kann ein Angreifer für *keine* `client_id` einen Nachweis erzeugen, den der Server akzeptiert, ob sie bereits vergeben ist oder nicht; ein Leak des gemeinsamen Secrets ist daher der einzige Weg, auf diese Weise eine Identität zu besetzen oder zu kapern. Der Nachweis wird mit `hmac.compare_digest()` (in konstanter Zeit) geprüft, sodass kein Timing-Seitenkanal genutzt werden kann, um ihn Byte für Byte zu erraten. Die Bindung des Nachweises an eine frische Nonce und den aktuellen Timestamp (geprüft gegen `REGISTRATION_TIMESTAMP_WINDOW_SECONDS`, wobei die Nonce zusätzlich in `used_nonces` protokolliert wird, sodass sie niemals zweimal verbraucht werden kann - Abschnitt 3.4) bedeutet, dass eine mitgeschnittene Registrierungsnachricht nicht einfach später per Replay wiederverwendet werden kann, selbst nicht von jemandem, der sie wortwörtlich von der Leitung aufgezeichnet hat. Nach der Registrierung ist jede weitere Nachricht dieses Clients mit RSA-PSS signiert, und zwar mit einem privaten Schlüssel, den der Server nie zu sehen bekommt - der Server schlägt den zugehörigen öffentlichen Schlüssel anhand der `client_id` in seiner eigenen Tabelle `clients` nach, **niemals** anhand eines in die eingehende Nachricht selbst eingebetteten Schlüssels, sodass eine Nachricht nicht einfach durch Anhängen eines Schlüssels die Identität eines anderen beanspruchen kann (`receive_secure_message()` in `network_utils.py`, der Zweig `is_from_client`). Eine Signatur, die sich nicht gegen den gespeicherten Schlüssel verifizieren lässt, wird sofort abgelehnt, die Verbindung wird geschlossen, und die Zähler für die Verbindungsgesundheit dieses Clients verzeichnen den Fehlschlag (Abschnitt 3.1) - sie wird nie stillschweigend akzeptiert oder mit einem anderen Schlüssel erneut versucht.

**2. Kann sich jemand als der Server ausgeben?**

Dies ist die einzige Stelle, an der das Design eine reale, eingestandene Lücke aufweist statt einer entschärften: Der öffentliche Schlüssel des Servers wird einem sich registrierenden Client *innerhalb der Registrierungsantwort selbst* übergeben, die - wie der Registrierungs-Request - vollständig unsigniert und unverschlüsselt übertragen wird, weil der Client noch keinen Server-Schlüssel hat, gegen den er eine Signatur verifizieren könnte (Abschnitt 2.2.3). Ein im Netzwerk positionierter Angreifer, der genau im Moment der *ersten* Registrierung eines Clients präsent ist, könnte sein eigenes Schlüsselpaar anstelle desjenigen des Servers einschleusen, und von diesem Zeitpunkt an würde der Client jeden künftigen Request für diesen Angreifer verschlüsseln und alles, was dieser signiert, als authentisch akzeptieren. Nichts im Übertragungsprotokoll selbst verhindert dies - es handelt sich um ein Bootstrap-Problem nach dem Prinzip Trust on First Use (TOFU), strukturell vergleichbar mit SSH-Host-Keys bei der ersten Verbindung zu einem Host. Die Gegenmaßnahme ist prozedural, nicht kryptografisch: `register_with_server()` gibt die Fingerprints der öffentlichen Schlüssel von Client und Server (Abschnitt 2.3.4/2.4.1) gerade deshalb aus, damit ein Administrator sie *vor* dem Ausführen von `cltmanager.py confirm` über einen separaten Kanal vergleichen kann (Telefon, ein separater vertrauenswürdiger Kanal, physisches Ablesen der Ausgabe des Servers selbst). Wird dieser Vergleich ausgelassen - oder über denselben Netzwerkpfad durchgeführt, den ein Angreifer bereits kontrolliert -, ist er vollständig wirkungslos. Es gibt in diesem Protokoll nirgends eine Zertifizierungsstelle, kein Pinning und keine persistierte Datei mit „bekannten Server-Schlüsseln“; wird das Identitäts-Schlüsselpaar des Servers jemals neu erzeugt (z. B. im in `docs/internal/security/SECURITY_FINDINGS.md` beschriebenen Szenario, in dem eine beschädigte Konfiguration die Neuerzeugung des Schlüssels erzwingt - siehe den Fehlerpfad von `Server.__init__` in `common/server_utils.py`), schlägt bei jedem bereits registrierten Client die Signaturprüfung stillschweigend fehl, ohne einen automatischen Mechanismus zum erneuten Vertrauen; dies ist bewusst der sicherere Fehlermodus (geschlossen, nicht offen), bedeutet aber, dass jeder Client denselben Out-of-band-Vergleich erneut durchlaufen muss.

**3. Kann eine mitgeschnittene oder veränderte Nachricht per Replay wiederverwendet oder manipuliert werden?**

Jede Nachricht nach der Registrierung ist sowohl signiert als auch verschlüsselt (Abschnitt 2.3.2) - eine Manipulation am Ciphertext oder an den Klartext- und anschließend neu komprimierten Bytes macht die RSA-PSS-Signatur ungültig, die geprüft wird, bevor die Nachricht in irgendeiner Weise verarbeitet wird. Jede `request`-Nachricht trägt zudem ihre eigene Nonce und ihren eigenen Timestamp, exakt nach dem Vorbild des Verfahrens bei der Registrierung (`create_request_message()` in `common/message_utils.py` erzeugt sie automatisch; `handle_request()` in `common/server_utils.py` prüft und verbraucht sie über dieselbe Tabelle `used_nonces`/`consume_nonce()`, die auch die Registrierung verwendet - Abschnitt 3.4) - unbedingt erforderlich, ohne Fallback für eine Nachricht, der eines der beiden Felder fehlt. Eine Byte für Byte identische, zuvor gültige Nachricht, die später per Replay erneut gesendet wird - selbst kurz danach, über eine völlig neue Verbindung -, wird sofort abgelehnt, bevor überhaupt ein für den jeweiligen request_type spezifischer Handler läuft, unabhängig davon, ob dieser Request-Typ zufällig idempotent ist.

Ein Replay von *Antworten* vom Server an den Client (ein bösartiger bzw. MITM-Server, der dem Client eine alte Antwort erneut zuspielt) ist eine andere, separate Bedrohung, die von diesem Mechanismus nicht abgedeckt wird - zur verwandten Lücke bei der Identitätsvortäuschung des Servers siehe die TOFU-Diskussion in Punkt 2. Die clientseitige Aktualitätsprüfung von `retrieve` (Abschnitt 2.4.4 - ein vorhandenes, noch gültiges lokales Zertifikat wird nie durch ein älteres überschrieben) begrenzt nebenbei die praktischen Auswirkungen einer veralteten, per Replay wiederverwendeten Antwort für diesen einen Request-Typ, dies ist jedoch keine allgemeine Garantie für alle Antworttypen.

**4. Was passiert, wenn das Protokoll fehlerhafte, übergroße oder unerwartete Inhalte empfängt?**

- **Übergroße/feindselige Längenangaben**: `MAX_MESSAGE_SIZE` und `MAX_SIGNATURE_SIZE` begrenzen, wie viel die deklarierten Längenfelder eines Kommunikationspartners angeben dürfen, bevor der Server die Annahme sofort verweigert (Abschnitt 2.2.1); `MAX_DECOMPRESSED_MESSAGE_SIZE` begrenzt zusätzlich die *Ausgabe* von zlib und schließt damit die Decompression-Bomb-Variante desselben Angriffs, die eine reine Begrenzung der Übertragungsgröße übersehen würde.
- **Beschädigtes Framing durch einen unvollständigen Lese-/Schreibvorgang**: Wie im Beispiel in Abschnitt 2.2.1 ausführlich dargestellt, werden die Felder für das Längenpräfix und das Verschlüsselungs-Flag mit einem einzigen `recv()`-Aufruf statt mit einer akkumulierenden Schleife gelesen, und jeder Sendevorgang ist ein bloßes `send()` statt `sendall()` - beides sind latente Lücken, die das Framing einer Verbindung bei einem unvollständigen Lese-/Schreibvorgang desynchronisieren können; sie werden in `issue.md` als noch nicht behoben geführt. Sie erlauben es einem Kommunikationspartner derzeit nicht, eine Signaturprüfung zu fälschen oder zu umgehen; der Fehlermodus ist eine beschädigte/abgelehnte Nachricht oder eine hängende Verbindung, keine Umgehung der Authentifizierung.
- **Nicht parsebares JSON, fehlende Felder oder unerwartete Typen**: `receive_secure_message()`, `process_message()` und jede `handle_*`-Methode sind in breite `try/except`-Blöcke eingebettet, die jede Exception abfangen (einen `json.JSONDecodeError`, einen `KeyError` durch ein als vorhanden angenommenes Feld, einen `TypeError` durch einen Wert mit falscher Struktur) und sie entweder in eine saubere Ablehnung (`return None`, wodurch diese Verbindung geschlossen wird) oder in ein generisches `create_response_message("error", False, {"message": "..."})` umwandeln - niemals in eine unbehandelte Exception, die den Handler-Thread, geschweige denn den Server-Prozess, zum Absturz bringen könnte. `message_utils.is_valid_message()` ergänzt eine erste, kostengünstige Strukturprüfung (erforderliche Felder für `register`/`request`/`response`/`congestion` vorhanden), bevor eine Nachricht überhaupt weitergeleitet wird.
- **Ein verstümmeltes oder unbekanntes Verschlüsselungs-Flag**: Jedes Byte außer dem wörtlichen `0x01` wird als „nicht verschlüsselt“ behandelt (Framing-Tabelle in Abschnitt 2.2.1) - ein tatsächlich verschlüsselter Payload, der auf diese Weise falsch gekennzeichnet ist, lässt sich schlicht nicht als Klartext dekomprimieren und wird über dieselbe breite Exception-Behandlung wie oben abgelehnt, statt fälschlich als gültiger Klartext interpretiert zu werden.
- **Eine Antwort an einen nicht aufgelösten Client-Schlüssel**: `handle_client()` prüft unmittelbar vor jedem Aufruf von `send_secure_message()` ausdrücklich noch einmal, ob für alles außer einer Registrierungsantwort tatsächlich ein öffentlicher Client-Schlüssel aufgelöst wurde (Abschnitt 2.3.2) - sollte diese Invariante jemals durch einen Bug an anderer Stelle verletzt werden, schließt der Server die Verbindung, statt jemals eine authentifiziert wirkende Antwort ohne tatsächliche Verschlüsselung dahinter zu senden.
- **Missbrauch auf Verbindungsebene**: Ein Lese-Timeout pro Verbindung (`DEFAULT_TIMEOUT`, unmittelbar nach `accept()` gesetzt) schließt einen Kommunikationspartner, der sich verbindet und dann ins Stocken gerät, und `HttpAbuseTracker` (Abschnitt 2.2.2.1) eskaliert wiederholte fehlerhafte Requests auf dem HTTP-Piggyback-Pfad zu einer temporären Sperre des `/24`-Subnetzes - beides greift, bevor überhaupt eines der beiden Teilprotokolle identifiziert ist. Weder die Socket-Accept-Schleife noch der Thread-Pool der Verbindungs-Handler hat derzeit eine Obergrenze (eine unbegrenzte Anzahl gleichzeitig angenommener Verbindungen erhält jeweils einen eigenen Daemon-Thread); dies bleibt ein offener Aspekt der Ressourcenerschöpfung für einen Server, der einem nicht vertrauenswürdigen Netzwerk ausgesetzt ist - siehe die verbleibende Hälfte von Finding #7 in `docs/internal/security/SECURITY_FINDINGS.md`.

### 2.4. Lebenszyklus von Zertifikaten

```mermaid
sequenceDiagram
    participant C as Client host
    participant S as Server
    participant A as Admin (cltmanager/admintui)
    participant Acme as acme.sh (crtrequest.py)

    C->>S: register (proof of registration secret)
    S-->>C: server public key
    C-->>S: client public key
    A->>A: compare printed key fingerprints
    A->>S: cltmanager confirm <client>
    C->>S: request <fqdns> (request_type=certificates)
    S-->>S: client_certificate_relations row, status=0
    A->>S: cltmanager assign <client> <fqdns>
    S-->>S: status=1 (approved)
    Acme->>Acme: crtrequest.py (scheduled, or "Issue now")
    Acme->>S: DNS check (optional), then acme.sh issuance
    S-->>S: certificates row populated, key encrypted at rest
    C->>S: retrieve <fqdns>
    S-->>C: key + certificate + intermediate (decrypted just for this response)
```

#### 2.4.1. Registrierung und Bestätigung von Clients

1. `client.py init` erzeugt das Schlüsselpaar des Clients und speichert das Registration Secret, das ihm übergeben wurde.
2. `client.py register` sendet die `register`-Nachricht (Abschnitt 2.2.3/2.3.4); bei Erfolg gibt es die Fingerprints sowohl seines eigenen als auch des öffentlichen Schlüssels des Servers aus.
3. Die Registrierung erscheint auf dem Server als unbestätigt (in der Standardauflistung von `cltmanager.py` oder im Tab „Clients“ von `admintui`).
4. Ein Administrator vergleicht die ausgegebenen Fingerprints über einen separaten Kanal mit dem Administrator des Clients und führt dann `cltmanager.py confirm <client-id>` aus, wodurch der Status des Clients auf `confirmed` gesetzt wird.

Nur bestätigte Clients können anschließend Zertifikate anfordern oder abrufen. `cltmanager.py revoke <client-id>` macht Schritt 4 jederzeit rückgängig - es hebt die Bestätigung des Clients vollständig auf (z. B. wenn der Verdacht besteht, dass sein Schlüssel kompromittiert ist, oder wenn der Host außer Betrieb genommen wird), unabhängig von und ohne Bezug zu einer bestimmten Zertifikatsberechtigung (`revoke_permission` aus Abschnitt 2.4.2 ist dagegen der Befehl, der den Zugriff auf einzelne Zertifikate entzieht).

#### 2.4.2. Zertifikats-Request und Freigabe durch den Administrator

Eine Zeile in `client_certificate_relations` - ein Client, verknüpft mit einem FQDN-Satz, mit dem Status `0` (ausstehend/nicht zugewiesen) oder `1` (freigegeben/aktiv) - kann auf zwei Wegen entstehen:

- **Vom Client initiiert**: `client.py request <fqdns>` sendet einen `certificates`-Request; der Server legt die Zeile mit `status=0` an, sofern für genau diesen FQDN-String noch keine existiert.
- **Vom Administrator initiiert**: `cltmanager.py assign <client> <fqdns>` (oder das Äquivalent in `admintui`) legt die Zeile direkt mit `status=1` an oder aktualisiert sie, unabhängig davon, ob der Client sie jemals angefordert hat.

Die Freigabe eines vom Client initiierten Requests besteht schlicht darin, `assign` erneut für dieselben FQDNs auszuführen, wodurch der Status von `0` auf `1` wechselt. `cltmanager.py revoke_permission <client> <fqdns>` macht eine bestimmte Berechtigung (oder mit `all` als Parameter statt der FQDNs alle Berechtigungen eines Clients) jederzeit rückgängig - dies betrifft immer nur die *Relation*, niemals das zugrunde liegende Zertifikat selbst, das unverändert bleibt und weiterhin anderen Clients zugewiesen werden kann. (Nicht zu verwechseln mit `cltmanager.py revoke <client>`, einem anderen Befehl auf Client-Ebene, der die Bestätigung eines Clients vollständig aufhebt - Abschnitt 2.4.1.) Weder das Anfordern noch die Freigabe löst `acme.sh` aus - die Ausstellung ist immer ein eigenständiger, separater Schritt (Abschnitt 2.4.3).

`assign` akzeptiert optional `--valid-until DATETIME`, damit die Berechtigung zu einem bestimmten UTC-Datum/-Zeitpunkt automatisch abläuft (sowohl reine Datumsangaben wie `2026-12-31` als auch vollständige ISO-Datetimes funktionieren); lassen Sie die Option weg, erhalten Sie eine Berechtigung, die nie von selbst abläuft (Standard). `cltmanager.py set_expiry <client> <fqdns> <DATETIME|never>` ändert den Ablaufzeitpunkt einer bereits erteilten Berechtigung, ohne deren Status zu verändern. Sobald `permission_valid_until` überschritten ist, wird die Berechtigung von jeder Zugriffsprüfung exakt wie eine entzogene behandelt (dreistufige Prüfung aus Abschnitt 2.4, Abschnitt 3.3) - die Berechtigungstabellen von `admintui` kennzeichnen sie mit dem Status-Suffix „(expired)“, statt die Zeile zu entfernen, sodass die Historie der Berechtigung sichtbar bleibt.

#### 2.4.3. ACME-Ausstellung über acme.sh

Zertifikate gelangen auf einem von zwei Wegen in die Datenbank:

- **Manuell** (`crtmanager.py addlocal`/`update`): liest vorhandene Schlüssel-, Zertifikats- und Intermediate-Dateien direkt ein und extrahiert die FQDNs aus dem Zertifikat selbst. `acme.sh` ist dabei nie beteiligt.
- **Automatisiert** (`crtrequest.py`, läuft als `sslcrtsrv-issuer` - Abschnitt 2.3.5 - und nie mehr als ein Durchlauf gleichzeitig, Abschnitt 6.5 in `MANUAL.de.MD`): für jeden für einen traditionellen Client freigegebenen (`status=1`) FQDN-Satz (Batch-Modus - z. B. über den mitgelieferten Timer oder per Cron; Freigaben eines ACME-Accounts werden übersprungen, seine Zertifikate werden aus seinen eigenen CSRs ausgestellt, Abschnitt 2.7) oder für einen bestimmten Satz (`--cert-name`, z. B. „Issue now“ in `admintui`):
  1. Legt eine `certificates`-Zeile an oder verwendet eine vorhandene wieder - bei einem völlig neuen Zertifikat einen „Platzhalter“ mit leeren Schlüssel-/Zertifikatsdaten und einem vorläufigen Gültigkeitsdatum.
  2. Prüft zunächst die DNS-Delegation (Abschnitt 2.5.2), sofern nicht `--no-check-dns` angegeben wurde; ein Zertifikat, bei dem sie fehlt, wird mit einer Warnung übersprungen, und keiner der weiteren Schritte dieser Liste wird dafür ausgeführt.
  3. Ruft `acme.sh --issue`/`--renew` auf, wobei `--home` auf das eigene, dedizierte Arbeitsverzeichnis dieses Zertifikats (`cert_home_dir/cert-<id>`) zeigt, zusammen mit `--dns dns_pdns` (Abschnitt 2.3.3 von `MANUAL.de.MD`), und übergibt die Zugangsdaten des DNS-Providers als Umgebungsvariablen. Aus einem CSR ausgestellte Zertifikate verwenden stattdessen eigene Homes: `cert-<id>-acme-a<Account-ID>` für ACME-Server-Orders und `cert-<id>-c<Client-DB-ID>` für den CSR-Modus. Bei einem gemeinsamen Home könnte acme.sh einen aus einem gespeicherten Domain-Schlüssel erzeugten CSR signieren statt des übergebenen; zusätzlich wird ein Zertifikat verworfen, dessen öffentlicher Schlüssel nicht zum CSR passt.
  4. Liest bei Erfolg die resultierenden Dateien wieder von der Festplatte ein, verschlüsselt den privaten Schlüssel für die Speicherung (Abschnitt 2.3.3) und aktualisiert die `certificates`-Zeile.
  5. Entfernt bei jedem Fehlschlag - ob `acme.sh` selbst fehlschlägt oder zwar erfolgreich ist, aber keine Zertifikatsdatei hinterlässt - nur die in Schritt 1 angelegte Platzhalterzeile, **niemals** die zum Client gehörige Zeile in `client_certificate_relations`, sodass ein Zertifikat, das nie tatsächlich ausgestellt wurde, immer als ausstehender Request sichtbar bleibt, statt stillschweigend aus der Ansicht zu verschwinden.

Der ACME-Provider eines Zertifikats wird standardmäßig aus der Server-Konfiguration übernommen, kann aber pro Zertifikat überschrieben werden (`crtmanager.py set-provider`), einschließlich des speziellen Markers `manual`, der das Zertifikat dauerhaft von der Automatisierung durch `crtrequest.py` ausschließt.

#### 2.4.4. Abruf von Zertifikaten und clientseitige Speicherung

`client.py retrieve <fqdns>` sendet einen `retrieve`-Request; der Server antwortet nur, wenn der Client bestätigt ist, seine Relation für diese FQDNs den Status `status=1` hat und ein echtes Zertifikat (kein Platzhalter) existiert. Die Ziele werden mit `--key`/`--cert`/`--intermediate`/`--combined` (Zertifikat und Intermediate zu einer „fullchain“-Datei verkettet) und/oder `--all` gewählt (eine Dateinamensvorlage, die Schlüssel, Zertifikat und Intermediate auf einmal erzeugt, jedoch nicht die kombinierte Version).

Bevor etwas geschrieben wird, vergleicht der Client das Ende der Gültigkeit des *abgerufenen* Zertifikats mit dem, was bereits am Ziel von `--cert` vorhanden ist; ist die vorhandene Datei bereits gleich neu oder neuer, bleiben alle Zieldateien unverändert und `--exec` wird vollständig übersprungen, sodass ein geplanter `retrieve` nicht unnötig Dateien neu schreibt oder Dienste neu startet, wenn sich tatsächlich nichts geändert hat. Die Antwort des Servers meldet, ob tatsächlich geschrieben wurde (`certificate_replaced`), und `client.py` beendet sich gezielt dann mit einem eigenen Code (`10`), wenn dies nicht der Fall war, sodass ein Wrapper-Skript „bereits aktuell“ von einem „tatsächlichen Fehler“ oder „Erfolg“ unterscheiden kann.

Bevor eine Datei geschrieben wird, werden der abgerufene Schlüssel, das Zertifikat und das/die Zwischenzertifikat(e) als Paket geprüft (`validate_certificate_bundle()` in `common/crypto_utils.py`): Jeder vorhandene Teil lässt sich als gültige PEM-Daten einlesen, der öffentliche Schlüssel des Zertifikats passt zum privaten Schlüssel, und das/die Zwischenzertifikat(e) bilden eine korrekte Kette zum Zertifikat (`Certificate.verify_directly_issued_by()`). Schlägt eine Prüfung fehl, wird nichts geschrieben - der Client gibt den Grund aus und beendet sich wie bei jedem anderen Fehler beim Abruf, und die bereits am Zielort vorhandenen Dateien bleiben unverändert.

Die Datei mit dem privaten Schlüssel (`--key` bzw. die von `--all` erzeugte Schlüsseldatei) wird über `write_secure_text()` in `common/system_utils.py` geschrieben, das sie unabhängig von der umask des Prozesses nur für den Eigentümer lesbar anlegt (`0600`) - eine bereits vorhandene Datei unter diesem Pfad wird ebenfalls auf `0600` eingeschränkt. Zertifikat, Zwischenzertifikat und kombinierte Datei enthalten keinen privaten Schlüssel und behalten den Standardmodus der umask. Läuft ein Dienst, der den Schlüssel liest, unter einem anderen Benutzer als root, passen Sie Eigentümer oder Gruppe der Schlüsseldatei im `--exec`-Befehl an.

`--exec <command>` führt nach einem echten (nicht übersprungenen) Schreibvorgang einen Shell-Befehl aus - typischerweise, um den Dienst neu zu laden, der das Zertifikat verwendet. Seine Umgebung enthält `SSLCRTSRV_CERT_THUMBPRINT`, den SHA-1 des neuen Zertifikats über DER als Hex in Großbuchstaben (die Form, die Windows-Werkzeuge für den Zertifikatspeicher verwenden).

`--pfx PATH` schreibt Schlüssel, Zertifikat und Intermediate-Kette als PKCS#12 (`client_utils.build_pfx()`, `pkcs12.serialize_key_and_certificates()`, Anzeigename = CN des Zertifikats). Mit Passwort (`--pfx-password-file`, erste Zeile, oder `$SSLCRTSRV_PFX_PASSWORD`) wird `BestAvailableEncryption` verwendet (AES-256-CBC, PBKDF2); ohne Passwort ist die Datei unverschlüsselt. Die PFX-Datei läuft wie die Schlüsseldatei über `write_secure_text()`. Für den Vergleich "bereits aktuell" wird die PFX-Datei mit demselben Passwort zurückgelesen, wenn weder `--cert` noch `--combined` angegeben ist.

**Geprüfte Installation** (`--service-check`, `install_with_service_check()` in `common/service_check.py`, Abschnitt 9.16 in `MANUAL.de.MD`): Existiert mindestens eine Zieldatei, muss zuerst jedes Ziel einen TLS-Handshake abschließen (`precheck()`, bis zu 3 Versuche); der SHA-256 (DER) seines Leaf-Zertifikats wird festgehalten, bei einem Fehlschlag wird nichts geschrieben. Vorhandene Dateien werden nach `<Pfad>.sslcrtsrv-bak` kopiert (`shutil.copy2`; unter Windows erhalten die Kopien von Schlüssel- und PFX-Dateien die eingeschränkte ACL, die eine Kopie nicht übernimmt), die neuen Dateien geschrieben und `--exec` ausgeführt; `wait_for_certificate()` fragt dann alle 2 Sekunden jedes Ziel ab, jede Verbindung mit 10 Sekunden Timeout, bis es den Fingerprint des neuen Zertifikats präsentiert oder `--service-timeout` abgelaufen ist. Bei Erfolg werden die Sicherungen gelöscht und im CSR-Modus der neue Schlüssel als aktiv markiert. Andernfalls werden die Sicherungen zurückverschoben (`os.replace`), neue Dateien ohne Vorversion entfernt, `--exec` erneut ausgeführt (mit dem Fingerabdruck des Zertifikats, das vor der Installation in der `--cert`-/`--combined`-/`--pfx`-Datei stand), und die Ziele müssen ihre Fingerprints aus der Vorprüfung präsentieren - Ergebnis `rolled_back` (Exit `11`) oder `service_failed` (Exit `12`, auch wenn nichts wiederherzustellen war); im CSR-Modus bleibt dann das bisherige `active_fp`. Der Handshake verwendet `CERT_NONE` mit der angegebenen SNI, sodass abgelaufene, selbstsignierte und Staging-Zertifikate gleich verglichen werden. STARTTLS (`smtp`: EHLO/STARTTLS, `imap`: `a1 STARTTLS`, `pop3`: STLS, `ftp`: AUTH TLS) wird vor dem Handshake über den rohen Socket gesprochen, sodass die SNI der Name des Zertifikats ist, nicht die verbundene IP. `_run_dispatch_and_notify()` sendet die Exits 11 und 12 als Event `error` mit eigenem Betreff (`_Outcome.subject`).

**Download-Tracking**: Jeder erfolgreiche `retrieve` (bei dem der private Schlüssel tatsächlich entschlüsselt und zurückgegeben wurde - kein abgelehnter/fehlgeschlagener) protokolliert `last_download_at` sowie einen Snapshot des `validity_end_date` des Zertifikats *zu diesem Zeitpunkt* in der Zeile des Clients in `client_certificate_relations` (Abschnitt 3.3). Da eine Erneuerung `certificates.validity_end_date` an Ort und Stelle überschreibt, ermöglicht erst dieser Snapshot es `scs-crtmanager warn-stale-downloads` (Abschnitt 6.3 von `MANUAL.de.MD`), später zu erkennen, dass ein Client noch die damals abgerufene Kopie verwendet, selbst wenn das Zertifikat auf dem Server inzwischen weiterentwickelt wurde - etwas, das die aktuelle `certificates`-Zeile allein nicht offenlegen kann. Ein fehlgeschlagener Abrufversuch (keine Berechtigung, Zertifikat nicht gefunden, Fehler bei der Entschlüsselung) ändert hieran nie etwas - nur eine echte, erfolgreiche Übergabe von Schlüsselmaterial.

#### 2.4.5. Erneuerung, Ablauf und Behandlung von Staging/Production

Der Batch-Modus von `crtrequest.py` erneuert ein Zertifikat, wenn `renewal_due()` es verlangt: Es ist abgelaufen oder hat kein gültiges Datum, sein gespeicherter Erneuerungszeitpunkt (`next_renewal_at`) ist erreicht, oder es bleiben weniger als 14 Tage - was zuerst eintritt.

`next_renewal_at` folgt der ACME Renewal Information (ARI, RFC 9773). Nach jeder Ausstellung ruft `acme.sh` das von der CA vorgeschlagene Fenster ab, wählt darin einen zufälligen Zeitpunkt und speichert ihn als `Le_NextRenewTime` in der Domain-Konfiguration des `--home` des Zertifikats (ohne ARI bei der CA seinen eigenen Standardzeitplan); `crtrequest.py` übernimmt ihn in `next_renewal_at` (`record_issued_renewal_state()`), ebenso beim ersten Durchlauf für ein Zertifikat, das noch keinen hat. Vor jeder Fälligkeitsprüfung fragt `refresh_renewal_state()` den `renewalInfo`-Endpoint der CA erneut ab (`common/ari.py`: RFC-9773-CertID aus Authority Key Identifier und Seriennummer des Zertifikats; Directory aus `Le_API` der Konfiguration, sodass Staging und Production getrennt bleiben), sobald `ari_next_check_at` erreicht ist. Wie `renew()` von `acme.sh` selbst behält sie einen gespeicherten Zeitpunkt innerhalb des neuen Fensters und wählt sonst einen neuen zufälligen Zeitpunkt darin. Die nächste Prüfung richtet sich nach `Retry-After`, begrenzt auf 1-24 Stunden (standardmäßig 24 Stunden, 6 Stunden nach einem fehlgeschlagenen Abruf, der den gespeicherten Zeitpunkt unverändert lässt). Eine so beschlossene Erneuerung übergibt `acme.sh` immer `--force`, damit dessen eigener gespeicherter Zeitplan daraus kein RENEW_SKIP macht. Zertifikate im CSR-Modus (Abschnitt 2.4.6) folgen denselben Regeln mit den `cert_*`-Spalten der Relation. An ACME-Accounts weitergereichte Zertifikate erneuert der ACME-Client selbst; für sie ruft `crtrequest.py` nur einmal täglich das Upstream-Fenster ab (`refresh_acme_certificate_windows()`), das `scs-acme-server` unter `renewal-info` ausliefert (Abschnitt 2.7.2). `--staging` fordert Zertifikate aus der Staging-/Testumgebung der CA statt aus der Production-Umgebung an und überschreibt niemals ein vorhandenes, noch gültiges Production-Zertifikat, sofern nicht zusätzlich `--force` angegeben wird; umgekehrt überschreibt ein Production-Request immer ein vorhandenes Staging-Zertifikat und erzwingt eine echte Neuausstellung, statt sich auf die eigene „nichts geändert“-Überspringlogik von `acme.sh` zu verlassen (die sonst das alte Staging-Zertifikat bestehen ließe). Ob ein gespeichertes Zertifikat tatsächlich ein Staging-Zertifikat ist (`is_staging`), wird anhand einer Prüfung des Issuer-Felds des tatsächlich ausgestellten Zertifikats gegen eine Liste bekannter Issuer-Strings von Staging-CAs korrigiert, statt einfach dem übergebenen Flag zu vertrauen - so kann dieser Wert nicht stillschweigend von dem abweichen, was tatsächlich auf der Festplatte liegt.

`--force-dns-refresh` ist eine separate, bewusst ausgelöste Operation - nicht Teil der routinemäßigen Erneuerung -, die für jedes betroffene Zertifikat eine echte Neuausstellung erzwingt, und zwar speziell, um einen frisch rotierten Token des DNS-Providers sofort in den gespeicherten Zustand von `acme.sh` zu übernehmen, statt auf das natürliche Erneuerungsfenster jedes einzelnen Zertifikats zu warten.

#### 2.4.6. Private Schlüssel beim Client (CSR-Modus)

Eine optionale Alternative pro Client und FQDNs-Set, die der Client wählt. Der Client erzeugt den privaten Schlüssel (`common/client_keystore.py`; Standard ECDSA P-256) und sendet mit seiner `certificates`-Anfrage einen CSR. Der Server erhält den Schlüssel nie.

- **Anfrage:** `common/server_utils.py` prüft den CSR (`validate_client_csr()` in `common/csr_utils.py`): gültige Signatur; SAN-Menge entspricht genau den angeforderten FQDNs (ohne Beachtung der Groß-/Kleinschreibung, keine zusätzlichen oder fehlenden Namen); Schlüssel RSA ≥ 2048 oder EC P-256/P-384; nicht der Identitätsschlüssel des Clients. Anschließend speichert er den CSR in der Relation des Clients (`set_relation_csr()`) und legt die Relation bei Bedarf mit `status=0` an. Ein CSR mit neuem Schlüssel an einer Relation, die bereits ein Zertifikat hat, setzt `csr_reissue_pending`, wenn `reissue` `now` ist (Standard); mit `at_renewal` ersetzt er nur den gespeicherten CSR, den die nächste planmäßige Erneuerung signiert. Ein unbekannter `reissue`-Wert wird abgelehnt.
- **Ausstellung:** Der CSR-Durchlauf von `crtrequest.py` (nach der traditionellen Schleife sowie bei `--cert-name`) bearbeitet jede freigegebene Relation eines bestätigten Nicht-ACME-Clients mit CSR, die kein Zertifikat, eine ausstehende Neuausstellung oder zur Erneuerung fällig ist (Abschnitt 2.4.5; `csr_relation_needs_issuance()`). Er führt `acme.sh --signcsr --force` in `cert-<id>-c<Client-DB-ID>` aus, prüft, dass der Schlüssel-Fingerprint des Zertifikats `csr_key_fingerprint` entspricht, und speichert Zertifikat und Kette in der Relation (`store_relation_certificate()`). Ein Fehlschlag wird in `last_issuance_attempt_at`/`last_issuance_error` festgehalten; der Batch-Lauf versucht es nach einer Stunde erneut, `--cert-name` sofort. Die traditionelle Batch-Schleife überspringt Relationen mit CSR; ein Zertifikat mit ausschließlich Clients im CSR-Modus erhält keine Ausstellung mit Server-Schlüssel. Die gemeinsame `certificates`-Zeile wird nur aktualisiert, wenn sie keinen Server-Schlüssel enthält, sodass Listen auch für reine CSR-Zertifikate ein Datum zeigen.
- **Abruf:** wird aus den eigenen Spalten der Relation bedient, nie aus `certificates`; das Download-Tracking verwendet `cert_validity_end_date`. Der Client gleicht `cert_key_fingerprint` mit seinen lokalen Schlüsseln ab, prüft das Bundle mit diesem Schlüssel und schreibt nichts, wenn keiner passt.
- **Schlüsselwechsel:** `client.py rekey` erzeugt einen neuen Schlüssel und sendet pro Zertifikat einen neuen CSR mit `reissue: now` (`--at-renewal`: `at_renewal`); alte Schlüssel bleiben erhalten, bis `retrieve` ein Zertifikat für den neuen Schlüssel installiert (Schlüssel werden nach Fingerprint abgelegt, `<Schlüsselverzeichnis>/<Name>/<Fingerprint>.key`).
- **Schlüssellaufzeit:** Jeder Schlüssel speichert `created_at` und `lifetime_months` (1-36, Standard `csr_defaults.key_lifetime_months` oder 12). `client.py retrieve` ruft zuerst `_rotate_keys()` auf: `rotate_expired_keys()` erzeugt für jeden verwendeten Namen, dessen Laufzeit abgelaufen ist, einen neuen Schlüssel, und jedes Zertifikat, dessen `csr_fp` vom aktuellen Fingerprint seines Schlüssels abweicht (`certificates_needing_csr()`), erhält einen neuen CSR mit `reissue: at_renewal`. Ein nicht angenommener CSR lässt `csr_fp` unverändert und wird beim nächsten Lauf erneut gesendet. Fehler dabei ändern den Exit-Code von `retrieve` nicht.
- **Rate Limits:** Jeder Client im CSR-Modus erhält für dieselben Namen ein eigenes Zertifikat, daher gilt das Limit von Let's Encrypt für doppelte Zertifikate (5 pro Woche) clientübergreifend. `crtrequest.py` warnt, wenn mehr als 5 CSR-Relationen ein FQDNs-Set teilen.

### 2.5. Design der DNS-01-Delegation

#### 2.5.1. CNAME-Delegationsschema

Die DNS-01-Validierung benötigt einen TXT-Record unter `_acme-challenge.<domain>`, aber das primäre/autoritative DNS vieler Organisationen kann die Art von dynamischen, automatisierten Updates, die `acme.sh` dort vornehmen muss, nicht entgegennehmen. Die Antwort dieses Projekts besteht darin, nur genau diesen einen Namen pro Domain per `CNAME` an eine kleine, separate Subzone zu delegieren, die auf einem DNS-Backend gehostet wird, das `acme.sh` programmatisch aktualisieren *kann* (Abschnitt 2.3.3 von `MANUAL.de.MD`) - das eigentliche, primäre DNS der Domain bleibt ansonsten unberührt.

Der genau benötigte CNAME-Eintrag hängt von der Form der Domain ab (`crtrequest._acme_challenge_dns_name()`):

| Domain | Erforderlicher CNAME-Eintrag |
|---|---|
| Eine normale Domain, z. B. `example.com` | `_acme-challenge.example.com` |
| Eine Subdomain, z. B. `mail.example.com` | `_acme-challenge.mail.example.com` |
| Ein Wildcard, z. B. `*.example.com` | **Sowohl** `*._acme-challenge.example.com` (ein wörtlicher Wildcard-Record - **nicht** der RFC-8555-Name mit „entferntem `*.`“, der sonst mit dem Eintrag der Basis-Domain kollidieren würde) **als auch** `_acme-challenge.example.com` - Let's Encrypt verlangt auch einen Nachweis der Kontrolle über die Basis-Domain, selbst wenn diese nicht selbst als SAN im Zertifikat enthalten ist |

Jeder dieser CNAME-Einträge zeigt auf dasselbe Ziel: `_acme-challenge.<CHALLENGE_ALIAS>`, wobei `CHALLENGE_ALIAS` einmalig in `crtrequest_config.json` konfiguriert wird und von allen Domains gemeinsam genutzt wird, die dieser Server verwaltet. Die delegierte Subzone selbst benötigt außer ihrem eigenen `NS`-Record keine manuellen Einträge - `acme.sh` verwaltet alles darunter dynamisch über die API des DNS-Backends.

**Eine Konsequenz, die ausdrücklich erwähnt werden sollte: Die zu zertifizierende Domain muss überhaupt nicht auf etwas Erreichbares auflösen.** Die DNS-01-Validierung fragt immer nur den TXT-Record `_acme-challenge.<domain>` ab (über den oben genannten CNAME) - anders als bei HTTP-01/TLS-ALPN-01 wird nie eine Verbindung zur eigenen A/AAAA-Adresse der Domain aufgebaut. Ein rein interner Hostname - einer ohne jeglichen öffentlichen A/AAAA-Record, der nur innerhalb eines privaten Netzwerks oder über Split-Horizon-DNS auflösbar ist - kann über dieses Design dennoch ein öffentlich vertrauenswürdiges Zertifikat erhalten, solange seine Zone öffentlich genug delegiert ist, dass die oben beschriebene CNAME-Kette abfragbar ist (die delegierte Subzone bzw. `CHALLENGE_ALIAS` benötigt eine öffentliche DNS-Präsenz, der zertifizierte Name selbst nicht). In Kombination mit dem Konnektivitätsmodell des Client/Server-Protokolls, bei dem Verbindungen ausschließlich vom Client initiiert werden (Abschnitt 2.2), bedeutet dies, dass weder der Domainname noch der Host, der ihn verwendet, jemals eingehende Erreichbarkeit, eine öffentliche IP oder auch nur eine eigene öffentliche DNS-Auflösung benötigt - siehe den Vergleich in Abschnitt 1.7, wie sich dies gegenüber HTTP-01-basierten Ansätzen verhält, die dies überhaupt nicht leisten können.

#### 2.5.2. DNS-Prüfung (Standard / --no-check-dns / --check-dns-only)

- **Standard** (kein Flag erforderlich): eine automatisch aktive Sperre im normalen Ablauf von Ausstellung/Erneuerung. Bevor `acme.sh` für ein Zertifikat aufgerufen wird, löst `crtrequest.py` für jede Domain dieses Zertifikats den erwarteten CNAME-Eintrag auf (bzw. die Einträge - eine Wildcard-Domain benötigt zwei, siehe die Tabelle in Abschnitt 2.5.1), über `dig +short CNAME`, und bestätigt, dass jeder davon auf das erwartete Ziel `_acme-challenge.<CHALLENGE_ALIAS>` zeigt. Ein Zertifikat, das die Prüfung nicht besteht, wird mit einer Warnung übersprungen, ohne dass jemals `acme.sh` aufgerufen oder eine Platzhalterzeile angelegt wird - die Verarbeitung fährt einfach mit dem nächsten Zertifikat fort.
- **`--no-check-dns`** deaktiviert diese Sperre vollständig und stellt das frühere, bedingungslose Verhalten wieder her (z. B. wenn `dig` nicht installiert ist und die zusätzlichen Abfragen wirklich nicht gewünscht sind).
- **`--check-dns-only`** ist eine reine Diagnose, unabhängig von den anderen beiden: dieselbe Prüfung, eigenständig ausgeführt für ein Zertifikat (`--cert-name`) oder für jeden FQDN-Satz, den der Server aktuell verwaltet; dabei wird nie `acme.sh` aufgerufen oder die Datenbank verändert, unabhängig vom Ergebnis. Nützlich, um zu bestätigen, dass DNS tatsächlich bereit ist, bevor Sie einen Request freigeben oder sich auf den nächsten geplanten Erneuerungslauf verlassen.

Alle drei benötigen `dig` (Abschnitt 2.3.2 von `MANUAL.de.MD`); keine von ihnen führt eine Abfrage durch oder schlägt stillschweigend fehl, wenn `CHALLENGE_ALIAS` nicht konfiguriert oder `dig` nicht installiert ist - beide Zustände werden stattdessen klar gemeldet. Der Dialog „Issue now“ in `admintui` (Tabs „Requests“/„Certificates“) verfügt über eine Checkbox „Skip DNS check“, die `--no-check-dns` entspricht und standardmäßig nicht aktiviert ist; die Taste `d` in denselben Tabs sowie der Button „Check DNS (all tracked certificates)“ im Tab „Maintenance“ führen stattdessen die eigenständige Prüfung `--check-dns-only` über eine kleine Subprozess-Brücke aus.

### 2.6. Live-Reload und Versionierung der Konfiguration

`server.py` überwacht seine eigene Konfigurationsdatei mithilfe der Linux-API `inotify` (Abschnitt 2.1 von `MANUAL.de.MD`) auf Änderungen, und zwar über einen kleinen `ctypes`-Wrapper statt über eine Polling-Schleife oder eine zusätzliche Abhängigkeit. Die Überwachung wird auf das *übergeordnete Verzeichnis* der Datei gesetzt, nicht auf die Datei selbst, sodass sie sowohl ein atomares Ersetzen übersteht (ein Texteditor schreibt eine temporäre Datei und benennt sie über das Original um) als auch ein Überschreiben an Ort und Stelle (so schreibt der serverseitige Code zum Speichern der Konfiguration sie, einschließlich des Tabs „Config“ von `admintui`). Bei jeder relevanten Änderung - einem Schreibvorgang, einer Attributänderung, einem Umbenennen über die Datei oder dem Löschen der Konfigurationsdatei - protokolliert der Server dies, schließt seinen Listening-Socket sauber und führt sich an Ort und Stelle neu aus (`python3 -m sslcrtsrv.server`, dieselbe PID, dieselben ursprünglichen Argumente), wobei er die neue Konfiguration exakt so übernimmt, als wäre er von Hand neu gestartet worden. Kein Supervisor (`systemd` oder ein anderer) muss dies bemerken oder beteiligt sein.

Ein einziger Versions-String (`sslcrtsrv.__version__`) ist die einzige maßgebliche Quelle, die überall dort verwendet wird, wo eine Version sonst stillschweigend auseinanderlaufen könnte: beim Flag `--version` jedes Konsolenskripts, bei der Prüfung zur Build-Zeit im Debian-Packaging, ob die Version in `debian/changelog` tatsächlich damit übereinstimmt, bei den Ausgabedateinamen von `build-tarballs.py` und beim Selbst-Update-Abgleich des Clients mit dem Paketkatalog des Servers (Abschnitt 2.2.2).

### 2.7. ACME-Server-Schnittstelle (RFC 8555)

`scs-acme-server` ist ein zweiter, unabhängiger Server-Prozess, über den ACME-Clients von *Drittanbietern* (certbot, `acme.sh` selbst, die integrierte ACME-Unterstützung eines Routers oder einer Appliance, ...) Zertifikate über das standardisierte Protokoll nach RFC 8555 direkt bei diesem Projekt anfordern können - anstelle von oder zusätzlich zu dem in den Abschnitten 2.1-2.4 beschriebenen eigenen Client/Server-Protokoll. Alles in diesem Abschnitt ist additiv: Am traditionellen Protokoll ändert sich nichts, und ein Deployment, das `acme_enabled` nie aktiviert, verhält sich genau so, als gäbe es diesen Abschnitt nicht. Die vollständige Design-Begründung - einschließlich neun Review-Runden, die mehrere der unten beschriebenen Invarianten geprägt haben - findet sich in `docs/internal/planning/ACME_SERVER_DESIGN.md`; dieser Abschnitt ist die Zusammenfassung für Betreiber.

#### 2.7.1. Zwei parallele Schnittstellen, eine gemeinsame Datenbank

```mermaid
flowchart TB
 subgraph Server["Server Host"]
        ServerProcess["Server Process (traditional protocol)"]
        AcmeServerProcess["scs-acme-server (RFC 8555)"]
        SQLiteDB["Database"]
        CrtRequest["CrtRequest"]
        AcmeTool["acme.sh"]
  end
    Client["Traditional Client (scs-client)"] <-- TCP --> ServerProcess
    AcmeClient["Third-Party ACME Client"] -- HTTPS via reverse proxy --> AcmeServerProcess
    ServerProcess <--> SQLiteDB
    AcmeServerProcess <--> SQLiteDB
    CrtRequest <-- Both traditional and ACME orders --> SQLiteDB
    CrtRequest -- Uses --> AcmeTool
```

`scs-acme-server` liest und schreibt *dieselbe* Datenbank wie alle anderen Komponenten (Abschnitt 3) - es gibt keine separate ACME-Datenbank und keinen separaten `init`-Subcommand: Er liest die `acme_*`-Felder direkt aus derselben `server_config.json`, die auch der traditionelle Server verwendet (Abschnitt 5.1/4.6 von `MANUAL.de.MD`). Die Zertifikatsausstellung selbst läuft weiterhin über `crtrequest.py` (Abschnitt 2.4.3) - `scs-acme-server` ruft `acme.sh` nie selbst auf; er nimmt nur Orders und CSRs entgegen, und der bestehende, per Cron gesteuerte Durchlauf von `crtrequest.py` (Abschnitt 9.3 von `MANUAL.de.MD`) greift sie zusammen mit seiner Arbeit für das traditionelle Protokoll im selben Lauf auf. Ein ACME-Account ist schlicht eine `Client`-Zeile mit `client_kind='acme'` (Abschnitt 2.7.3) - die Client-Listenansichten von `cltmanager.py`/`admintui` zeigen ACME-Accounts und traditionelle Clients nebeneinander an, unterschieden durch dieses Feld.

**Die FQDN-Menge eines Zertifikats kann von beiden Schnittstellen unabhängig verwaltet werden, jeweils mit einem eigenen Zertifikat.** Jede Seite schützt nur ihren eigenen Schreibvorgang auf die gemeinsame `certificates`-Zeile: Die CSR-Relay-Ausstellung von `scs-acme-server` überspringt die Aktualisierung dieser Zeile, wenn sie bereits einen privaten Schlüssel aus dem traditionellen Protokoll (oder einen manuell importierten) enthält, da das eigene Zertifikat eines ACME-Clients ohnehin immer aus seinem eigenen, separaten `acme_certificates`-Datensatz ausgeliefert wird; die traditionelle Ausstellungsschleife schreibt einfach wie gewohnt ihren eigenen echten Schlüssel samt Zertifikat, da auf der ACME-Seite nie etwas aus der gemeinsamen Zeile liest, um das eigene Zertifikat auszuliefern. Der traditionelle Batch-Durchlauf berücksichtigt nur Freigaben traditioneller Clients, nie die eines ACME-Accounts - ein FQDN-Satz, der nur für ACME-Accounts freigegeben ist, erhält keine traditionelle Ausstellung. `database.is_acme_managed(fqdns)` meldet, ob für einen fqdns-Wert eine aktive ACME-Order existiert; die traditionelle Ausstellungsschleife von `crtrequest.py` nutzt dies ausschließlich für eine informative Log-Zeile - den vollständigen Mechanismus beschreibt §6.4 („Coexistence with the traditional protocol“) in `ACME_SERVER_DESIGN.md`.

#### 2.7.2. Protokollablauf und Endpoints

```mermaid
sequenceDiagram
    participant AC as ACME Client
    participant AS as scs-acme-server
    participant A as Admin (cltmanager/admintui)
    participant CR as crtrequest.py

    AC->>AS: GET directory
    AC->>AS: HEAD new-nonce
    AC->>AS: POST new-account (JWK-signed)
    AS-->>AS: Client row, client_kind='acme', status='registered'
    A->>AS: cltmanager acme_confirm <client>
    AC->>AS: POST new-order (kid-signed)
    AS-->>AS: AcmeOrder row, status='pending'
    A->>AS: cltmanager assign <client> <fqdns>
    AC->>AS: POST finalize (CSR)
    AS-->>AS: AcmeProcessingLock acquired, status='processing'
    CR->>CR: scheduled crtrequest.py pass
    CR->>CR: acme.sh --signcsr (no private key ever touches this server)
    CR-->>AS: AcmeOrder status='valid', AcmeCertificate row inserted
    AC->>AS: POST order (poll)
    AC->>AS: POST certificate (download)
```

Alle unten aufgeführten Endpoints liegen unterhalb des Pfadpräfixes von `acme_external_url` (Abschnitt 4.6 von `MANUAL.de.MD`) und sind in `common/acme_server_utils.py` implementiert:

| Endpoint | Methode | Zweck |
|---|---|---|
| `directory` | `GET` | Directory-Discovery nach RFC 8555 - die URLs aller anderen unten aufgeführten Endpoints. Der einzige Endpoint (neben `new-nonce`), den ein Client mit einem einfachen, nicht authentifizierten Request erreichen darf. |
| `new-nonce` | `HEAD`/`GET` | Stellt eine frische Anti-Replay-Nonce aus (`Replay-Nonce`-Header) - erforderlich vor jedem signierten `POST`. |
| `new-account` | `POST` | Registriert einen neuen ACME-Account - offene, nicht authentifizierte Selbstregistrierung (jeder JWK kann sich registrieren), genau so, wie das `register` des traditionellen Protokolls (Abschnitt 2.2.3) für jeden Schlüssel offen ist. Was tatsächlich Zugriff gewährt, ist ebenfalls dasselbe wie dort: die Bestätigung durch einen menschlichen Admin (siehe unten). |
| `account/<id>` | `POST` (POST-as-GET oder Update) | Einen Account abrufen oder aktualisieren (nur Kontaktdaten). |
| `account/<id>/orders` | `POST` (POST-as-GET) | Die Orders dieses Accounts auflisten - begrenzt (Abschnitt 2.7.3), keine vollständige, unbegrenzte Historie. |
| `new-order` | `POST` | Eine neue Order für einen oder mehrere DNS-Identifier anlegen. Wird sofort abgelehnt, wenn ein Identifier die grundlegende syntaktische Prüfung nicht besteht (Label-Syntax nach RFC 1035/1123, Längengrenzen, ein einzelnes Wildcard ganz links, IDNA-kodierte Unicode-Domains, keine IP-Adress-Literale - Abschnitt 11.5 von `MANUAL.de.MD`). Hat derselbe Account bereits eine offene, noch nicht finalisierte und nicht abgelaufene Order für denselben fqdns-Wert, wird diese zurückgegeben (`201`, gleiche `Location`), statt eine neue anzulegen - ACME-Clients beginnen jeden Lauf mit `new-order`, so häufen Wiederholungsversuche keine Orders an. Kann frei neben einem Zertifikat aus dem traditionellen Protokoll oder einer aktiven ACME-Order eines anderen Accounts für dieselben Identifier bestehen (Abschnitt 2.7.1) - mehrere gleichzeitige Orders für einen fqdns-Wert sind erlaubt; tatsächlich abgelehnt wird erst ein *konkurrierendes* zweites `finalize` für denselben fqdns-Wert, während bereits eines `processing` ist, und zwar mit `orderConflict` (Abschnitt 2.7.3). Eine RFC-9773-CertID in `replaces` wird geprüft: Ein Zertifikat eines anderen Accounts (`403 unauthorized`), eines ohne gemeinsamen Identifier mit der Order (`400 malformed`) oder eines, das bereits eine andere Order im Status `processing` oder `valid` und heruntergeladen nennt (`409 alreadyReplaced`; eine Ersetzung, die mit `invalid` endete oder nie heruntergeladen wurde, zählt nicht), wird abgelehnt; eine CertID, die dieser Server nicht ausgestellt hat, wird ignoriert. |
| `order/<id>` | `POST` (POST-as-GET) | Den Status einer Order abfragen (Polling). |
| `order/<id>/finalize` | `POST` | Den CSR einreichen, sobald die Order extern freigegeben wurde (siehe unten) - in diesem Moment wechselt die Order zu `processing` und wird für `crtrequest.py` sichtbar. Sofern `acme_trigger_crtrequest_on_finalize` nicht `false` ist (Standard `true`), wird außerdem `<data_dir>/crtrequest.trigger` neu geschrieben, was über `sslcrtsrv-crtrequest.path` einen sofortigen Durchlauf startet (Abschnitte 5.1/9.10 in `MANUAL.de.MD`). Ein erneutes `finalize` einer bereits `processing`/`valid` befindlichen Order mit demselben CSR-Schlüssel wie beim akzeptierten liefert den aktuellen Zustand der Order (`200`) statt `403 orderNotReady`, sodass ein Client, der das Polling aufgegeben hat und seine gespeicherte Order wieder aufnimmt, das Zertifikat trotzdem herunterladen kann; jeder andere Schlüssel erhält den `403`. Ein neues `finalize` wird mit `429 rateLimited` abgelehnt (`Retry-After: 3600`, Administrator benachrichtigt), solange der Account `acme_undownloaded_limit` (Standard 2) Zertifikate für dieselben fqdns hat, die innerhalb von `acme_undownloaded_window_days` (Standard 7) ausgestellt und nie heruntergeladen wurden (`count_undownloaded_acme_certificates()`). |
| `authz/<order>/<n>`, `chall/<order>/<n>` | `POST` (POST-as-GET) | Authorization- und Challenge-Objekte (Abschnitt 2.7.4 erklärt, warum diese die Admin-Freigabe beschreiben und keinen echten DNS-01/HTTP-01-Austausch). |
| `cert/<order>` | `POST` (POST-as-GET) | Das ausgestellte Zertifikat samt Intermediate-Kette herunterladen. Der erste Download setzt `acme_certificates.downloaded_at`. |
| `intermediate` | `GET` | Nicht authentifizierter, jederzeit abrufbarer Download des zuletzt ausgestellten Intermediate-Zertifikats - das `rel="up"`-Ziel, auf das jede `cert/<order>`-Antwort verweist. |
| `renewal-info/<CertID>` | `GET`/`HEAD` | RFC 9773 ACME Renewal Information, nicht authentifiziert: das vorgeschlagene Erneuerungsfenster für ein hier ausgestelltes Zertifikat (`404` für alle anderen), mit `Retry-After: 21600`. Da jedes Zertifikat von der Upstream-CA weitergereicht wird, ist das Fenster deren eigenes für dieses Zertifikat, das `crtrequest.py` (Abschnitt 2.4.5) in `acme_certificates` abruft; solange keines vorliegt, zwei Drittel bis drei Viertel der Laufzeit des Zertifikats. Im `directory` als `renewalInfo` angekündigt. |

**Die „Admin-Freigabe“ ersetzt die Challenge-Validierung per DNS-01/HTTP-01 vollständig.** Es gibt keinen echten Challenge-Austausch: Eine Order wird erst dann für `finalize` zulässig, wenn ein Admin `cltmanager.py assign` (Abschnitt 2.4.2 / Abschnitt 9.2 von `MANUAL.de.MD`) für dieses Paar aus Account und FQDNs ausführt - genau dieselbe Admin-Aktion, mit der das traditionelle Protokoll bereits einen Request freigibt. Die an den ACME-Client zurückgegebenen Authorization-/Challenge-Objekte sind schemakonform (Form nach RFC 8555, ein `status`, ein nicht leeres `challenges`-Array), beschreiben aber diese Out-of-Band-Freigabe und keine echte DNS- oder HTTP-Validierung - siehe Abschnitt 2.7.4 zu den Gründen und zu dem einen offenen Praxisrisiko, das damit verbunden ist.

#### 2.7.3. Datenmodell

Drei zusätzliche Spalten in bestehenden Tabellen sowie vier neue Tabellen (vollständige Referenz auf Spaltenebene: Abschnitt 3.1/3.2/3.6):

- **`clients.client_kind`** (`'custom'` oder `'acme'`) unterscheidet einen traditionellen Client von einem ACME-Account; **`clients.acme_key_thumbprint`** (JWK-Thumbprint nach RFC 7638, eindeutig) ist die Identität eines ACME-Accounts und spielt dieselbe Rolle wie `client_id` plus Schlüsselpaar bei einem traditionellen Client; **`clients.acme_contact`** speichert die optionalen Kontakt-URLs, die ein Account setzen kann.
- **`certificates.key_fingerprint`** speichert den Fingerprint des öffentlichen Schlüssels, der aktuell mit einem Zertifikat verknüpft ist - befüllt sowohl für traditionell als auch per ACME ausgestellte Zertifikate und dient dazu, eine echte Schlüsselrotation zu erkennen.
- **`acme_orders`** ist der einzige, maßgebliche Datensatz für den Ausstellungsstatus - eine separate „Issuance-Queue“-Tabelle gibt es bewusst nicht; der ACME-Durchlauf von `crtrequest.py` fragt `acme_orders` einfach direkt nach den Einträgen ab, die zur Bearbeitung bereitstehen (Abschnitt 6.3 von `MANUAL.de.MD`).
- **`acme_certificates`** ist ein *unveränderlicher Zertifikatsdatensatz pro Order* - eine Erneuerung legt eine komplett neue Zeile an, statt die der vorherigen Order zu überschreiben, sodass `cert/<old-order>` auch nach einer späteren Erneuerung weiterhin genau das zurückliefert, was diese Order tatsächlich ausgestellt hat. Die einzelne gemeinsame `certificates`-Zeile (genutzt vom traditionellen Protokoll, von `crtmanager.py` usw.) spiegelt immer nur die *neueste* wider.
- **`acme_processing_locks`** erzwingt „höchstens eine Order pro FQDN-Menge darf sich gleichzeitig mitten in der Ausstellung befinden“ - mit `fqdns` als Primärschlüssel, sodass ein zweites `finalize` für dieselbe FQDN-Menge sofort fehlschlägt (`orderConflict`), solange die erste noch verarbeitet wird.
- **`acme_nonces`** bildet die Grundlage für `new-nonce`/den Replay-Schutz - ein von `used_nonces` des traditionellen Protokolls (Abschnitt 3.4) getrennter Pool, da sich der Nonce-Lebenszyklus von ACME (spekulativ ausgestellt, bei der ersten Verwendung verbraucht) von dem einer an einen Request gebundenen Nonce unterscheidet.

#### 2.7.4. Sicherheitsmodell und bewusste Vereinfachungen

**JWS-Verifikation** (`verify_acme_jws()` in `common/acme_server_utils.py`) ist die einzige zentrale Prüfstelle, die jeder authentifizierte Endpoint durchläuft: Content-Type (`application/jose+json`), Struktur des Envelopes, eine Algorithmus-Allowlist (`RS256`/`ES256`/`ES384`), die korrekte Verwendung von `jwk` (nur new-account) bzw. `kid` (alle anderen), Übereinstimmung der signierten `url` mit der tatsächlichen Request-URL, Verbrauch der Nonce und die kryptografische Signatur selbst - aufgebaut auf `josepy` für die zugrunde liegenden JWK/JWS-Primitive (Abschnitt 2.2 von `MANUAL.de.MD`), daneben mit einer handgeschriebenen CSR-Schicht (`common/acme_jose.py`), da `josepy` überhaupt keine CSR-Unterstützung bietet.

**Die Account-Bestätigung spiegelt das Vertrauensmodell des traditionellen Protokolls wider, mit einem Unterschied, den man verstehen sollte.** `cltmanager.py acme_confirm <client-id>` (Abschnitt 6.4/9.10 von `MANUAL.de.MD`) ist das ACME-Gegenstück zu `cltmanager.py confirm` (Abschnitt 2.4.1) - ein verpflichtender, menschlicher Out-of-Band-Schritt, bevor ein Account überhaupt etwas tun kann. Der Unterschied: Beim `confirm`-Schritt des traditionellen Protokolls kann ein Admin *zwei* Fingerprints vergleichen (den des Clients und den des Servers - Abschnitt 2.3.4), da dieses Protokoll einen echten Handshake mit gegenseitiger Authentifizierung hat. Der Account-Schlüssel von ACME beweist nie etwas über den Server, daher zeigt `acme_confirm` immer nur den eigenen RFC-7638-Thumbprint des Accounts an (als Wörter dargestellt, mit demselben Helper `common/fingerprint_words.py` - Abschnitt 2.3.4), den der Admin mit dem abgleicht, was der anfragende Benutzer bzw. das anfragende System out-of-band übermittelt hat; es gibt keinen serverseitigen Fingerprint, mit dem er verglichen werden könnte.

**Optionales IP-Pinning als zweiter Faktor.** Für einen bekannten Client mit fester Quell-IP (z. B. den eigenen ACME-Client einer Firewall-Appliance) begrenzt `cltmanager.py set_allowed_ip <client-id> <ip-or-cidr>` (Abschnitt 6.4/9.10 von `MANUAL.de.MD`) den möglichen Schaden, falls ein Account-Schlüssel jemals kompromittiert wird - zusätzlich zur JWS-Kryptografie, die ohnehin jeden Request authentifiziert. Ein Request, dessen Quell-IP nicht passt, wird bewusst mit exakt derselben Antwort `403`/`unauthorized`/„Account is not yet confirmed“ abgelehnt wie bei einem unbestätigten Account, damit ein sondierender Angreifer nichts darüber erfährt, *warum* ein Request abgelehnt wurde. Standardmäßig wird gegen den direkten TCP-Peer geprüft; `X-Forwarded-For` wird nur dann vertraut, wenn dieser Peer selbst die konfigurierte `acme_trusted_proxy_ip` ist (Abschnitt 4.6/5.1 von `MANUAL.de.MD`) - niemals bei einem beliebigen verbindenden Peer, da sonst jeder den Pin umgehen könnte, indem er diesen Header einfach selbst setzt. Standardmäßig deaktiviert (keine Einschränkung); kein Ersatz für die Account-Bestätigung, sondern eine zusätzliche Einschränkung darüber hinaus.

**Was dieses Design bewusst nicht leistet** und warum es innerhalb seines eigenen Bedrohungsmodells dennoch sicher ist: Es gibt keine echte Challenge-Validierung per DNS-01/HTTP-01/TLS-ALPN-01 (Abschnitt 2.7.2 oben) - die Authorization wird ausschließlich durch denselben Admin-Freigabeschritt erteilt, auf den sich bereits das traditionelle Protokoll stützt, und nicht durch den Nachweis der Kontrolle über die Domain auf dem Übertragungsweg. Dies ist eine bewusste Vereinfachung für v1, kein Versehen, und die größte noch offene Frage dazu (Abschnitt 11.5 von `MANUAL.de.MD`/§11 von `ACME_SERVER_DESIGN.md`) ist, ob echte, unveränderte ACME-Clients ein Authorization-Objekt akzeptieren, das einen nicht standardisierten Challenge-Typ „bereits durch Admin validiert“ beschreibt - ein kleiner Prototyp-Test gegen Let's Encrypt Staging mit einem echten Client ist der empfohlene Weg, dies zu bestätigen, bevor Sie sich in der Produktion darauf verlassen. Ebenfalls nicht Teil von v1: `revokeCert`, Account-Key-Rollover (`keyChange`) und jede *echte* CAA-/Challenge-Typ-Validierung (die Upstream-CA - sofern im `crtrequest.py`-Provider eines Deployments überhaupt eine verwendet wird - ist diejenige, die die von ihr selbst geforderte Validierung tatsächlich durchführt) - die vollständige Liste finden Sie in `ACME_SERVER_DESIGN.md`, Abschnitt 9. External Account Binding, das in früheren Revisionen dieses Dokuments als nicht im Umfang enthalten aufgeführt war, ist inzwischen implementiert (Abschnitt 2.7.5 unten) - als optionaler Auto-Approval-Mechanismus (Opt-in), nicht als der verpflichtende EAB-Modus, den RFC 8555 §7.3.4 ebenfalls beschreibt (das Directory dieses Servers meldet immer `externalAccountRequired: false`, da die Selbstregistrierung ganz ohne Credentials ein vollständig unterstützter Weg bleibt).

#### 2.7.5. Auto-Approval für Trusted Clients (EAB / Contact-Token-Grants)

Ein `AcmeTrustGrant` (`common/database.py`) ist ein vom Admin ausgestelltes, out-of-band übermitteltes Pre-Shared-Credential, das beide manuellen Admin-Schritte (`acme_confirm` und `assign`, Abschnitt 2.7.4/`MANUAL.de.MD` Abschnitt 9.10) für ein bestimmtes, vom Admin als vertrauenswürdig eingestuftes Gerät zu einer Zero-Touch-Automatisierung zusammenfasst - Abschnitt 9.11 von `MANUAL.de.MD` ist die Schritt-für-Schritt-Anleitung für den Betrieb; dieser Abschnitt liefert die Design-Begründung. Ausdrücklich ein Komfortfeature mit reduzierter Sicherheit, niemals der Standardweg: Einem Gerät, das einen gültigen Grant vorlegt, wird vertraut, *weil der Admin bereits beim Erzeugen des Grants entschieden hat, ihm zu vertrauen*, nicht aufgrund von irgendetwas, das das Gerät selbst über seine eigene Identität beweist, abgesehen von „kennt dieses Secret“.

**Zwei Credential-Methoden, die sich einen gemeinsamen Grant-Datensatz teilen** (`allowed_fqdns_pattern`, optional `expires_at`, `revoked_at` für weiche Sperrung, `use_count`/`last_used_at` für Audits) - wiederverwendbar über viele Bootstrap-Vorgänge hinweg, nicht einmalig nutzbar, gemäß ausdrücklicher Produktentscheidung (2026-09-20):

- **RFC 8555 §7.3.4 External Account Binding.** `cltmanager.py acme_create_eab_grant` erzeugt ein `(kid, hmac_key)`-Paar; der HMAC-Schlüssel wird über `encrypt_for_storage()` aus `common/db_crypto.py` verschlüsselt gespeichert (derselbe Envelope, den bereits `Certificate.private_key` verwendet), da die HMAC-Verifikation - anders als bei einem Passwort - zum Prüfzeitpunkt die tatsächlichen Secret-Bytes benötigt und nicht einen Einweg-Hash. Die Verifikation (`verify_eab_jws()` in `common/acme_jose.py`) ist ein strukturell eigener Codepfad, getrennt von `verify_acme_jws()` für den äußeren JWS - bewusst nie über die Allowlist `ALLOWED_JWS_ALGS` dieser Funktion geführt, die jeden HMAC-Algorithmus gezielt ausschließt, um einen Alg-Confusion-Angriff auf den *äußeren* Envelope zu verhindern (Abschnitt 2.7.4 oben); für den inneren JWS des EAB ist per wörtlichem String-Vergleich ausdrücklich `alg: HS256` vorgeschrieben, nichts anderes. Der EAB-Payload wird mit dem vom Account selbst angegebenen JWK per RFC-7638-Thumbprint verglichen (nicht per bytegenauer Gleichheit) und ist damit robust gegenüber einem Client, der denselben Schlüssel mit anderer Feldreihenfolge neu serialisiert.
- **Contact-Feld-Token** - die Rückfalllösung für einen Client ganz ohne EAB-Unterstützung (entdeckt bei einem realen Deployment: FortiOS vor 7.6.3 bietet in seiner ACME-Konfiguration nur ein Freitextfeld „Email“, keine EAB-Felder). `cltmanager.py acme_create_contact_token_grant` erzeugt einen Token mit hoher Entropie, der nur als SHA-256-Hash gespeichert wird (hier besteht keine Anforderung an ein umkehrbares Secret, da diese Methode immer nur einen Gleichheitsvergleich benötigt). Der Admin konfiguriert das Contact-/E-Mail-Feld des Geräts als Plus-Adresse (`provisioning+<token>@anydomain`); `handle_new_account()` extrahiert den Token aus jedem `contact`-Eintrag dieser Form und schlägt ihn nach.

**Hook-Punkte** (`common/acme_server_utils.py`): `handle_new_account()` prüft *vor* dem Anlegen der Account-Zeile auf ein vorgelegtes EAB oder einen passenden Contact-Token und legt die Zeile, falls gefunden, direkt mit `status='confirmed'` und gesetztem `Client.trust_grant_id` an - atomar, nicht über ein separates nachträgliches Update (womit ein Zeitfenster vermieden wird, in dem die Zeile kurzzeitig unbestätigt existiert). Ein *behauptetes* EAB, dessen Verifikation fehlschlägt, wird sofort abgelehnt (nie stillschweigend zu einer normalen ausstehenden Registrierung herabgestuft, da sonst auch ein Versuch mit falschem/veraltetem Credential noch *irgendeinen* Account erzeugen würde, gegen den sich weitere Versuche richten ließen). `handle_new_order()` erweitert dieselbe `_get_relation(...) is None`-Prüfung auf die erste Order, die bereits für die Persistenz der Erneuerungsberechtigung existiert: Bei der tatsächlich ersten Order eines Trust-Grant-Accounts für einen bestimmten fqdns-Wert wird, wenn `fqdns_matches_trust_grant()` (Glob-Abgleich über `fnmatch`, mit erneuter Prüfung von Sperrung/Ablauf zum Request-Zeitpunkt, statt einer veralteten zwischengespeicherten Entscheidung zu vertrauen) true zurückgibt, die `ClientCertificateRelation` direkt mit `status=1` statt `0` angelegt - der nach außen sichtbare Status der Order ist sofort `ready`, ohne dass jemals `assign` ausgeführt wird.

**Die Sperrung wirkt sofort für neue Freigaben, aber nie rückwirkend für alte** - `revoke_acme_trust_grant()` setzt `revoked_at`, was sowohl die `find_active_*()`-Lookups (blockieren das Bootstrapping neuer Accounts) als auch `fqdns_matches_trust_grant()` (blockiert die Auto-Approval neuer fqdns-Werte) prüfen; eine bereits vor der Sperrung freigegebene `ClientCertificateRelation` bleibt unberührt - genau so, wie das Widerrufen einer normalen `assign`-Freigabe die Freigabe eines bereits ausgestellten Zertifikats nie rückgängig macht.

---

---

## 3. Datenbankschema

Der Zugriff erfolgt ausschließlich über ein SQLAlchemy-ORM (`common/database.py`) - kein Tool schreibt jemals direkt handgeschriebenes SQL gegen diese Tabellen (die einzige Ausnahme, `scs-dbmigrate`, beschreibt Abschnitt 3.5). `Base.metadata.create_all()` in `init_database()` legt fehlende Tabellen bei der ersten Verwendung an, ändert aber nie eine bestehende - eine Datenbank, die von einer älteren Version dieser Codebasis angelegt wurde, bevor eine Spalte/Tabelle existierte, muss mit `scs-dbmigrate upgrade-schema` (Abschnitt 3.5) auf den aktuellen Stand gebracht werden, bevor Sie irgendein anderes Tool dagegen starten; andernfalls verweigern diese den Start mit einer eindeutigen Fehlermeldung (`check_schema_is_current()` in `common/database.py`).

```mermaid
erDiagram
    clients ||--o{ client_certificate_relations : has
    certificates ||--o{ client_certificate_relations : has

    clients {
        int id
        string client_id
        string public_key
        datetime registration_date
        string status
        datetime last_successful_connection
        datetime first_unsuccessful_connection
        int unsuccessful_attempts
        string client_version
    }

    client_certificate_relations {
        int client_id
        string fqdns
        int status
        datetime permission_valid_until
        datetime last_download_at
        datetime last_download_validity_end_date
        string csr_pem
        bool csr_reissue_pending
        string cert_pem
        datetime cert_validity_end_date
    }

    certificates {
        int id
        string fqdns
        string public_key
        string private_key
        string intermediates
        datetime validity_end_date
        datetime last_update
        string acme_provider
        bool is_staging
        datetime next_renewal_at
    }

    used_nonces {
        string nonce
        datetime created_at
    }
```

### 3.1. clients

| Spalte | Typ | Anmerkungen |
|---|---|---|
| `id` | Integer, primary key, autoincrement | Die numerische Datenbank-ID (die die Befehle von `cltmanager.py` auch anstelle von `client_id` akzeptieren) |
| `client_id` | String, unique, not null | Der Bezeichner, unter dem sich der Client registriert hat (Abschnitt 2.4.1) |
| `public_key` | Text, not null | PEM, wie bei der Registrierung übermittelt |
| `registration_date` | DateTime | Wird bei der Registrierung gesetzt |
| `status` | String | `registered` (Standard, auch der Wert, auf den `revoke` zurücksetzt) oder `confirmed` - eine Freitextspalte, die in der Praxis immer nur diese beiden Werte enthält |
| `last_successful_connection`, `first_unsuccessful_connection`, `unsuccessful_attempts` | DateTime / DateTime / Integer | Werden automatisch (`update_client_connection_success`/`_failure` in `common/database.py`) aus `receive_secure_message()` in `common/network_utils.py` aktualisiert, einmal pro authentifizierter Nachricht eines bekannten, registrierten Clients: Eine erfolgreich verifizierte Nachricht setzt `last_successful_connection` auf den aktuellen Zeitpunkt und setzt die beiden anderen zurück; eine fehlgeschlagene Signaturprüfung erhöht `unsuccessful_attempts` und hält beim ersten Fehlschlag einer Serie `first_unsuccessful_connection` fest. Werden ausschließlich vom traditionellen Protokoll aktualisiert - die Authentifizierung eines ACME-Accounts basiert vollständig auf JWS (Abschnitt 2.7.4) und läuft nie über diesen Pfad, daher bleiben diese drei Spalten bei Zeilen mit `client_kind='acme'` dauerhaft leer. Wird im Tab „Clients“ von `admintui` als „Last connection“ und von `cltmanager.py list`/`listall` als „Last Successful Connection“ angezeigt. |
| `last_connection_ip` | String, nullable | Quelladresse der letzten erfolgreichen Verbindung bzw. des letzten erfolgreichen Requests des Clients - beim traditionellen Protokoll der direkte TCP-Peer, gesetzt zusammen mit `last_successful_connection` oben sowie bei einer erfolgreichen Registrierung (`handle_registration()` in `common/server_utils.py`); bei ACME die aufgelöste Request-Adresse (dieselbe `acme_trusted_proxy_ip`-/`X-Forwarded-For`-bewusste Auflösung, die auch das IP-Pinning verwendet, Abschnitt 2.7.4 - nicht der rohe TCP-Peer, der hinter dem obligatorischen Reverse Proxy sonst immer die eigene Adresse des Proxys wäre), gesetzt bei jedem erfolgreichen per kid authentifizierten JWS-Request (`verify_acme_jws()` in `common/acme_server_utils.py`), nicht jedoch bei `newAccount` selbst, da die Account-Zeile zu diesem Zeitpunkt noch nicht existiert. `NULL` bis zur ersten erfolgreichen Verbindung bzw. zum ersten erfolgreichen Request eines Clients. Wird im Tab „Clients“ von `admintui` sowie von `listall`/`confirm`/`revoke`/`delete` in `cltmanager.py` als „Last IP“ angezeigt. |
| `client_version` | String, nullable | Die `sslcrtsrv`-Version, die dieser Client zuletzt gemeldet hat (Hinweis zur Versionsankündigung in Abschnitt 2.2.3) - wird bei der Registrierung gesetzt und bei jeder weiteren authentifizierten Nachricht aktualisiert. `NULL` für einen Client, der sich noch nie mit einer Version verbunden hat, die dieses Feld meldet. Wird im Tab „Clients“ und im Detaildialog pro Client von `admintui` sowie von `cltmanager.py listall`/`list` als „Version“ angezeigt. |
| `client_kind` | String, not null | `'custom'` (Standard - eine klassische `scs-client`-Registrierung) oder `'acme'` (ein ACME-Account, der über den Endpunkt `new-account` von `scs-acme-server` angelegt wurde - Abschnitt 2.7.1/2.7.3). Alles andere in dieser Tabelle und in `client_certificate_relations` (Abschnitt 3.3) wird von beiden Arten identisch genutzt. |
| `acme_key_thumbprint` | String, unique, nullable | JWK-Thumbprint nach RFC 7638 (base64url) - die Identität eines ACME-Accounts (Abschnitt 2.7.4). `NULL` für eine Zeile mit `client_kind='custom'`. |
| `acme_contact` | Text, nullable | Die optionale(n) Kontakt-URL(s) des Accounts, wie über den protokolleigenen Account-Update-Endpunkt von ACME übermittelt/aktualisiert (Abschnitt 2.7.2) - JSON-kodiert. `NULL` für eine Zeile mit `client_kind='custom'` oder für einen ACME-Account, der nie eine gesetzt hat. |
| `allowed_source_ip` | String, nullable | Optionale IP-Bindung (`MANUAL.de.MD`, Abschnitt 9.10) - eine einzelne IP-Adresse oder eine CIDR-Netzangabe als String. `NULL` (der Standard) bedeutet uneingeschränkt. Wird über `cltmanager.py set_allowed_ip` gesetzt; wird nur für ACME-Accounts durchgesetzt, nie für das klassische Protokoll. |
| `trust_grant_id` | Integer, FK -> `acme_trust_grants.id`, nullable | Welcher Trust Grant (Abschnitt 3.7) diesen Account gegebenenfalls automatisch bestätigt hat (Abschnitt 2.7.5). `NULL` für jeden normal selbst registrierten Account und jede Zeile mit `client_kind='custom'`. |

### 3.2. certificates

| Spalte | Typ | Anmerkungen |
|---|---|---|
| `id` | Integer, primary key, autoincrement | Die numerische ID, die `crtmanager.py`/`cltmanager.py` anstelle eines FQDN-Sets akzeptieren und die für die Benennung des acme.sh-Arbeitsverzeichnisses `cert-<id>` aus Abschnitt 2.4.3 verwendet wird. Vor den austauschbaren Backends aus Abschnitt 3.5 war `fqdns` der Primärschlüssel dieser Tabelle, und es gab keine separate Spalte `id` - Aufrufer verwendeten stattdessen SQLites eigene implizite, backend-spezifische `rowid` (`fixed-issues.md`). |
| `fqdns` | String(512), unique, not null, indexed | Das kommagetrennte FQDN-Set. Nicht der Primärschlüssel, aber weiterhin der natürliche fachliche Schlüssel, über den alle anderen Tabellen verknüpft werden. |
| `public_key` | Text, not null | PEM im Klartext - nicht sensibel. |
| `private_key` | Text | Leer bei einem noch nicht ausgestellten Platzhalter; Chiffretext mit dem Präfix `ENC1:`, sobald verschlüsselt (Abschnitt 2.3.3); veraltetes Klartext-PEM, falls vor Einführung dieser Funktion hinzugefügt und noch nicht migriert. |
| `intermediates` | Text | PEM im Klartext. |
| `validity_end_date` | DateTime, not null | Ein Platzhalterdatum in der Vergangenheit (`2020-01-01`) für eine Platzhalterzeile; nach der Ausstellung das tatsächliche Ablaufdatum des Zertifikats. |
| `last_update` | DateTime | Wird beim Einfügen automatisch gesetzt und erneut, sobald die Zeile mit echten Daten aktualisiert wird. |
| `acme_provider` | String | Standardmäßig der im Server konfigurierte Standardwert; `manual` schließt das Zertifikat dauerhaft von `crtrequest.py` aus (Abschnitt 2.4.3). |
| `is_staging` | Boolean | Wird anhand des tatsächlichen Issuer-Felds des Zertifikats korrigiert, statt einfach dem angeforderten Wert zu vertrauen (Abschnitt 2.4.5). |
| `key_fingerprint` | String, nullable, indexed | Fingerprint des öffentlichen Schlüssels, für den das Zertifikat in `public_key` dieser Zeile ausgestellt wurde - wird sowohl für klassisch als auch für über ACME ausgestellte (Abschnitt 2.7.3) Zertifikate befüllt, sobald eines existiert; `NULL` für einen noch nicht ausgestellten Platzhalter. |
| `next_renewal_at` | DateTime, nullable | Wann `crtrequest.py` dieses Zertifikat erneuert (ARI-/`acme.sh`-Zeitpunkt, Abschnitt 2.4.5). `NULL`: kein Zeitpunkt bekannt, es gilt allein die 14-Tage-Regel. Wird bei jedem Austausch des Zertifikats geleert. |
| `ari_window_start` / `ari_window_end` | DateTime, nullable | Das zuletzt von `crtrequest.py` abgerufene, von der CA vorgeschlagene Erneuerungsfenster. |
| `ari_next_check_at` | DateTime, nullable | Wann `crtrequest.py` den `renewalInfo`-Endpoint der CA das nächste Mal abfragt. |

### 3.3. client_certificate_relations

Die Many-to-many-Verknüpfung zwischen Clients und Zertifikaten - zusammengesetzter Primärschlüssel `(client_id, fqdns)`, also eine Zeile pro Paar aus Client und FQDN-Set.

| Spalte | Typ | Anmerkungen |
|---|---|---|
| `client_id` | Integer, FK -> `clients.id` | Teil des zusammengesetzten Primärschlüssels. |
| `fqdns` | String, FK -> `certificates.fqdns` | Teil des zusammengesetzten Primärschlüssels. Muss zum Zeitpunkt des Einfügens **nicht** bereits in `certificates` existieren - genau so legt ein brandneuer Client-Request eine Relationszeile an, bevor jemals ein Zertifikat dafür ausgestellt wurde (Abschnitt 2.4.2). SQLite erzwingt diesen FK standardmäßig nicht (es wird nie `PRAGMA foreign_keys=ON` gesetzt), was diese Reihenfolge überhaupt erst möglich macht. |
| `status` | Integer, not null, `CHECK (status IN (0, 1))` | `0` = ausstehend/nicht zugewiesen, `1` = freigegeben/aktiv (Abschnitt 2.4.2). |
| `permission_valid_until` | DateTime | Optionaler automatischer Ablauf für genau diese FQDN-Berechtigung, unabhängig vom eigenen `validity_end_date` des Zertifikats. `NULL` (der Standard) bedeutet, dass die Berechtigung nie von selbst abläuft. Wird live zum Zugriffszeitpunkt durch `permission_is_active()` in `common/database.py` durchgesetzt - jede Zugriffsprüfung behandelt eine Berechtigung, deren `permission_valid_until` überschritten ist, genau wie eine mit `status=0`, ohne dass ein Hintergrundjob `status` selbst umschalten muss. Wird über `cltmanager.py assign --valid-until`/`set_expiry` oder die entsprechenden Felder in `admintui` gesetzt (Abschnitt 2.4.2, `MANUAL.de.MD`, Abschnitt 6.4). |
| `last_download_at` | DateTime, nullable | Wann dieser Client dieses Zertifikat zuletzt erfolgreich abgerufen hat (Hinweis zur Download-Verfolgung in Abschnitt 2.4.4). `NULL` bedeutet nie. |
| `last_download_validity_end_date` | DateTime, nullable | Momentaufnahme von `certificates.validity_end_date` *zum Zeitpunkt dieses Downloads* - nicht der Live-Wert, den eine spätere Erneuerung an Ort und Stelle überschreibt. Wird von `scs-crtmanager warn-stale-downloads` (`MANUAL.de.MD`, Abschnitt 6.3) mit dem aktuellen Live-Wert verglichen, um einen Client zu markieren, der noch eine inzwischen ersetzte Kopie verwendet. `NULL` genau dann, wenn `last_download_at` `NULL` ist. |
| `csr_pem` | Text, nullable | CSR-Modus (Abschnitt 2.4.6): der aktuelle CSR des Clients, PEM. Eine Relation ist im CSR-Modus, wenn dieses Feld gesetzt ist. |
| `csr_key_fingerprint` | String, nullable | SHA-256 der DER-SubjectPublicKeyInfo des CSR, hex. |
| `csr_updated_at` | DateTime, nullable | Zeitpunkt, zu dem der CSR zuletzt gesetzt wurde. |
| `csr_reissue_pending` | Boolean, not null, Standard false | Wird gesetzt, wenn ein CSR mit neuem Schlüssel einen ersetzt, zu dem bereits ein Zertifikat existiert, und die Anfrage `reissue: now` verlangt; die nächste erfolgreiche Ausstellung setzt es zurück. |
| `cert_pem` / `cert_intermediates` | Text, nullable | Eigenes Zertifikat und Kette dieses Clients (nur CSR-Modus). |
| `cert_validity_end_date` / `cert_issued_at` | DateTime, nullable | Ablaufdatum und Ausstellungszeitpunkt von `cert_pem`. |
| `cert_key_fingerprint` | String, nullable | Public-Key-Fingerprint von `cert_pem`; beim Speichern immer gleich `csr_key_fingerprint`. |
| `cert_is_staging` | Boolean, nullable | Ob `cert_pem` von einer Staging-CA stammt. |
| `last_issuance_attempt_at` / `last_issuance_error` | DateTime / Text, nullable | Letzte fehlgeschlagene Ausstellung im CSR-Modus; wird bei Erfolg geleert. Steuert die einstündige Wartezeit bis zum nächsten Versuch. |
| `cert_next_renewal_at`, `cert_ari_window_start`, `cert_ari_window_end`, `cert_ari_next_check_at` | DateTime, nullable | Erneuerungszeitpunkt von `cert_pem` - gleiche Bedeutung wie die entsprechenden Spalten von `certificates` (Abschnitt 3.2). |

### 3.4. used_nonces

Ein gemeinsamer Nonce-Pool, der sowohl die Anti-Replay-Prüfung der Registrierung als auch die jedes allgemeinen Requests stützt (`consume_nonce()` in `common/database.py`, Abschnitt 2.3.6 Punkt 3) - eine einzige Tabelle statt einer pro Verwendungszweck, da eine Kollision zwischen einer Registrierungs-Nonce und einer Request-Nonce kryptografisch ebenso vernachlässigbar ist wie eine Kollision zwischen den Nonces zweier verschiedener Clients.

| Spalte | Typ | Anmerkungen |
|---|---|---|
| `nonce` | String, primary key | Eine Zeile pro akzeptiertem Registrierungsversuch (Abschnitt 2.3.4) oder allgemeinem Request (Abschnitt 2.3.6 Punkt 3) - wird nie aktualisiert, nur eingefügt oder bereinigt. |
| `created_at` | DateTime | Dient bei jedem nachfolgenden Aufruf von `consume_nonce()` dazu, Nonces zu bereinigen, die älter als das jeweilige Zeitfenster sind (`REGISTRATION_TIMESTAMP_WINDOW_SECONDS` für die Registrierung, `REQUEST_TIMESTAMP_WINDOW_SECONDS` für alles andere). |

Kein Fremdschlüssel zu einer anderen Tabelle - sie dient ausschließlich dazu, eine abgefangene Nachricht nicht wiederverwendbar zu machen, unabhängig davon, zu welchem Client, Server oder Request-Typ sie gehört. Die alte Tabelle `registration_nonces` einer bestehenden Installation (aus der Zeit vor dieser Umbenennung) wird von `scs-dbmigrate upgrade-schema` automatisch entfernt (`alembic/versions/0005_drop_registration_nonces.py`) - `used_nonces` selbst wird, wie ihre Vorgängerin, nicht von Alembic verwaltet und einfach von `create_all()` in `init_database()` auf jeder Installation (neu) angelegt, die sie noch nicht hat.

### 3.5. Austauschbare Datenbank-Backends

SQLite ist der Standard und erfordert keine Konfiguration - eine einzelne Datei unter `data_dir` (`MANUAL.de.MD`, Abschnitt 8.1.2), kein separater Datenbankserver, der betrieben werden muss. MySQL/MariaDB und PostgreSQL werden ebenfalls vollständig unterstützt, für Deployments, die bereits einen gemeinsamen/entfernten Datenbankserver betreiben, einen schnelleren Standby benötigen, als es ein Backup einer SQLite-Datei auf Dateiebene bietet, oder die Daten des Servers zusammen mit anderen Diensten im selben DBMS verwalten möchten.

Das Backend wird über den optionalen Schlüssel `database` in `server_config.json` ausgewählt (`MANUAL.de.MD`, Abschnitt 5.1):

```json
"database": {
    "backend": "mysql",
    "mysql": {
        "host": "db.internal", "port": 3306,
        "user": "sslcrtsrv", "password": "...", "database": "sslcrtsrv"
    }
}
```

Wenn Sie `database` ganz weglassen (oder `"backend": "sqlite"` setzen), entspricht das genau dem bisherigen SQLite-Verhalten auf Basis von `data_dir` - keine bestehende Installation muss etwas ändern. Für `"mysql"`/`"postgresql"` bilden die Felder `host`/`port`/`user`/`password`/`database` des passenden Unterabschnitts die Verbindung; `port` ist standardmäßig 3306 bzw. 5432, wenn er weggelassen wird. Die Flags `--db-backend {sqlite,mysql,postgresql}`/`--db-host`/`--db-port`/`--db-user`/`--db-password`/`--db-name` von `server.py init` (`MANUAL.de.MD`, Abschnitt 6.1) und der Tab „Config“ von `admintui` (`MANUAL.de.MD`, Abschnitt 7.6) schreiben beide genau diesen Abschnitt - die CLI fügt ihn auf dieselbe Weise ein bzw. aktualisiert ihn, wie `--notifier` einen benannten Notifier einfügt oder aktualisiert, und das Formular im Tab „Config“ führt die Eingaben mit dem bereits Gespeicherten zusammen, sodass beim Wechsel des Backends dort und wieder zurück nie die Verbindungsdaten des anderen Backends verloren gehen.

Für die Verbindung zu MySQL muss das Python-Paket `PyMySQL` installiert sein (Debian: `python3-pymysql`); PostgreSQL erfordert `psycopg2` (Debian: `python3-psycopg2`) - beides sind optionale `pip`-/Debian-Abhängigkeiten, die nur dann eingebunden werden, wenn das jeweilige Backend tatsächlich konfiguriert ist (die Extras `mysql`/`postgresql` in `setup.cfg`), sodass eine reine SQLite-Installation keines von beiden benötigt. Die Spalten `client_id`/`fqdns` sind bei MySQL/MariaDB auf eine binäre Collation festgelegt, die zwischen Groß- und Kleinschreibung unterscheidet, passend zum Standardverhalten von SQLite/PostgreSQL, das ebenfalls zwischen Groß- und Kleinschreibung unterscheidet (die Standard-Collation von MySQL unterscheidet nicht zwischen Groß- und Kleinschreibung, wodurch sonst z. B. zwei Client-IDs kollidieren könnten, die sich nur in der Schreibweise unterscheiden).

**Einrichtung einer neuen Installation direkt auf MySQL/PostgreSQL** (ohne bestehende SQLite-Daten, die migriert werden müssten): Die Datenbank und der Benutzer müssen auf dem DB-Server bereits existieren - nichts in diesem Projekt führt `CREATE DATABASE` aus oder legt DB-Benutzer/Grants an, es werden lediglich `CREATE TABLE`s innerhalb einer bereits vorhandenen, leeren Datenbank ausgeführt. Auf dem DB-Server:

```sql
-- MySQL/MariaDB
CREATE DATABASE sslcrtsrv CHARACTER SET utf8mb4;
CREATE USER 'sslcrtsrv'@'%' IDENTIFIED BY '...';
GRANT ALL PRIVILEGES ON sslcrtsrv.* TO 'sslcrtsrv'@'%';

-- PostgreSQL
CREATE DATABASE sslcrtsrv;
CREATE USER sslcrtsrv WITH PASSWORD '...';
GRANT ALL PRIVILEGES ON DATABASE sslcrtsrv TO sslcrtsrv;
```

Anschließend auf dem sslcrtsrv-Server-Host: `sudo scs-server init --db-backend mysql --db-host ... --db-port ... --db-user ... --db-password ... --db-name ...` (oder der Tab „Config“ von `admintui`, `MANUAL.de.MD`, Abschnitt 7.6) - dies schreibt nur den Abschnitt `database` in `server_config.json` und rührt die Datenbank selbst nicht an. Sobald danach zum ersten Mal ein Tool mit dieser Konfiguration läuft (Start von `server.py` oder eines von `crtmanager.py`/`cltmanager.py`/`crtrequest.py`/`admintui`), legt `Base.metadata.create_all()` in `init_database()` automatisch alle Tabellen an - **für ein brandneues Backend ist kein `scs-dbmigrate`-Schritt erforderlich**; dieses Tool dient nur dazu, das Schema einer *bestehenden* Datenbank auf den aktuellen Stand zu bringen oder *bereits befüllte* Daten in ein anderes Backend zu kopieren (siehe unten).

**Schema-Upgrades und Backend-übergreifende Migration** sind bewusst aus allen Tools für den täglichen Betrieb (`server.py`/`crtmanager.py`/`cltmanager.py`/`admintui`) herausgehalten - diese legen beim ersten Start immer nur ein frisches, leeres, aktuelles Schema an und verweigern gegenüber einer bestehenden Datenbank, deren Schema älter als der laufende Code ist, den Start mit einer eindeutigen Fehlermeldung (`SchemaOutOfDate`), statt stillschweigend zu versuchen, es zu ändern. Sämtliche Schema-Weiterentwicklung und Backend-Migration ist Aufgabe des separaten Tools `scs-dbmigrate` (`MANUAL.de.MD`, Abschnitt 6.8), das zugleich die einzige Stelle in der Codebasis ist, die Alembic verwendet:

- `scs-dbmigrate upgrade-schema` bringt das Schema einer bestehenden Datenbank an Ort und Stelle auf den aktuellen Stand (z. B. das Hinzufügen von `certificates.id` bei einer bereits bestehenden Installation) - führen Sie dies einmalig aus, nachdem Sie `sslcrtsrv` über eine Version hinaus aktualisiert haben, die das Schema geändert hat, und bevor Sie irgendein anderes Tool starten. Die Ausführung gegen eine brandneue oder bereits aktuelle Datenbank ist ebenfalls unbedenklich (in beiden Fällen ein sauberer No-op).
- `scs-dbmigrate migrate --to-backend {sqlite,mysql,postgresql}` kopiert jede Client-, Zertifikats- und Berechtigungszeile in ein frisch angelegtes Ziel-Backend und lässt `server_config.json` anschließend darauf verweisen - das Quell-Backend und seine Daten bleiben unangetastet, sodass sich die Änderung bei Bedarf durch Zurücksetzen der Konfiguration rückgängig machen lässt. Der kurzlebige Anti-Replay-Zustand der Registrierungs-Nonces wird bewusst nicht kopiert; die einzige Auswirkung davon ist ein harmloses, einmaliges Fenster für eine erneute Registrierung bei jedem Client, der sich zum Zeitpunkt der Migration gerade mitten im Handshake befindet.

### 3.6. ACME-Tabellen: acme_orders, acme_certificates, acme_processing_locks, acme_nonces

```mermaid
erDiagram
    clients ||--o{ acme_orders : "places (account_client_id)"
    certificates ||--o{ acme_orders : "issues for (fqdns)"
    acme_orders ||--o| acme_certificates : "yields (order_id, immutable)"
    acme_orders ||--o| acme_processing_locks : "holds (order_id + fqdns)"

    acme_orders {
        int id
        int account_client_id
        string fqdns
        text identifiers_json
        text csr_pem
        string csr_key_fingerprint
        string status
        datetime created_at
        datetime expires_at
        datetime finalized_at
        int issuance_attempts
        datetime last_issuance_attempt_at
        text last_issuance_error
        datetime next_issuance_attempt_at
        string replaces
    }

    acme_certificates {
        int id
        int order_id
        text certificate_pem
        text intermediates
        string key_fingerprint
        datetime validity_end_date
        datetime created_at
        string ari_cert_id
        datetime ari_window_start
        datetime ari_window_end
        datetime downloaded_at
    }

    acme_processing_locks {
        string fqdns
        int order_id
        datetime locked_at
    }

    acme_nonces {
        string nonce
        datetime created_at
    }
```

| Tabelle | Spalte | Anmerkungen |
|---|---|---|
| **`acme_orders`** | `id` | Primärschlüssel - daraus werden die URLs `order/<id>`/`authz/<id>/<n>`/`chall/<id>/<n>`/`cert/<id>` gebildet. |
| | `account_client_id` | FK -> `clients.id` - der ACME-Account, der diese Order erstellt hat. |
| | `fqdns` | FK -> `certificates.fqdns` - dieselbe Konvention kommagetrennter FQDNs, die auch das klassische Protokoll verwendet (Abschnitt 3.2), sodass `is_acme_managed()` und die Schutzprüfungen der klassischen Schleife (Abschnitt 2.7.1) direkt vergleichen können. |
| | `identifiers_json` | Die Identifier der Order, genau wie an `new-order` übermittelt, JSON-kodiert - unverändert aufbewahrt für die Antworten auf Polling-Anfragen an `order/<id>`. |
| | `csr_pem` / `csr_key_fingerprint` | Werden erst gesetzt, wenn `finalize` erfolgreich ist (Abschnitt 2.7.2) - vorher `NULL`. Der Fingerprint des öffentlichen Schlüssels des CSR selbst, der zum Zeitpunkt von `finalize` mit dem Account-Schlüssel abgeglichen wird (die Ablehnung bei Account-Schlüssel gleich CSR-Schlüssel - `ACME_SERVER_DESIGN.md` §5.10/§11 Risiko 5). |
| | `status` | `pending` (angelegt, noch nicht finalisiert) -> `processing` (finalisiert, für `crtrequest.py` eingereiht) -> `valid` (ausgestellt) oder `invalid` (abgelaufen oder nach Überschreiten von `acme_max_issuance_attempts` fehlgeschlagen). Geht nie zurück. |
| | `created_at` / `expires_at` | `expires_at` (`acme_order_ttl_days` nach der Erstellung, `MANUAL.de.MD`, Abschnitt 5.1) ist der Wert, den der Bereinigungsdurchlauf (`MANUAL.de.MD`, Abschnitt 4.6 Punkt 4) prüft. |
| | `finalized_at` | Wird in dem Moment gesetzt, in dem `finalize` erfolgreich ist - die maßgebliche Markierung „wurde diese Order finalisiert“, an der sich `authorization_status()`/`challenge_status()` (Abschnitt 2.7.2) orientieren; sie wird bewusst nie allein aus `status` abgeleitet, da sich `status` auch aus Gründen ändert, die nichts mit der Finalisierung zu tun haben (Ablauf, fehlgeschlagene Ausstellung). |
| | `issuance_attempts`, `last_issuance_attempt_at`, `last_issuance_error`, `next_issuance_attempt_at` | Buchführung von `crtrequest.py` für Wiederholungsversuche (`MANUAL.de.MD`, Abschnitt 6.3/9.10) - begrenzter exponentieller Backoff zwischen den Versuchen, bis zu `acme_max_issuance_attempts`, bevor die Order ungültig gesetzt wird. |
| | `replaces` | RFC-9773-CertID aus `replaces` von `new-order` - das Zertifikat, das diese Order erneuert (Abschnitt 2.7.2). `NULL`, wenn nicht gesendet oder nicht hier ausgestellt. |
| **`acme_certificates`** | `id` | Primärschlüssel. |
| | `order_id` | FK -> `acme_orders.id`, **unique** - genau ein Zertifikat pro Order, für immer (Hinweis zur Unveränderlichkeit in Abschnitt 2.7.3). |
| | `certificate_pem` / `intermediates` / `key_fingerprint` / `validity_end_date` | Das ausgestellte Zertifikat selbst - eine dauerhafte, nie überschriebene Momentaufnahme dessen, was genau diese Order hervorgebracht hat, unabhängig davon, wie die gemeinsame Zeile in `certificates` später aussieht. |
| | `ari_cert_id` | RFC-9773-CertID des Zertifikats (AKI-Key-Identifier + Seriennummer), über die `renewal-info/<CertID>` und `replaces` es finden. |
| | `ari_window_start` / `ari_window_end` / `ari_next_check_at` | Das von der Upstream-CA vorgeschlagene Erneuerungsfenster für dieses Zertifikat und wann `crtrequest.py` es das nächste Mal abfragt (einmal täglich; nur aktuelle, nicht ersetzte Zertifikate). |
| | `downloaded_at` | Erster Download durch den ACME-Client (`cert/<order>`); NULL = nie abgerufen. Wird vom finalize-Limit (`acme_undownloaded_limit`) gezählt, und eine ausgestellte Ersetzung mit NULL hier zählt nicht für `alreadyReplaced` (Abschnitt 2.7.2). |
| **`acme_processing_locks`** | `fqdns` | Primärschlüssel - höchstens eine Zeile pro FQDN-Set, jemals; das ist der gesamte Mechanismus hinter „höchstens eine Order pro FQDN-Set darf gleichzeitig `processing` sein“ (Abschnitt 2.7.3). |
| | `order_id` | Welche Order die Sperre für dieses FQDN-Set aktuell hält. Die Freigabe (Löschen der Zeile) erfolgt eingegrenzt über **sowohl** `fqdns` als auch `order_id` gemeinsam, nie über `fqdns` allein - eine Freigabe allein über `fqdns` würde riskieren, bei einer Race Condition zwischen einer ablaufenden Order und einer neuen, die dasselbe FQDN-Set erneut sperrt, die Sperre einer *anderen*, neueren Order zu löschen (Nebenläufigkeitsanalyse in `ACME_SERVER_DESIGN.md` §4.4.1; verifiziert durch `tests/test_acme_concurrency.py`, `MANUAL.de.MD`, Abschnitt 9.10). |
| | `locked_at` | Wann die Sperre erworben wurde - rein informativ, wird selbst nicht für den Ablauf verwendet (das übernimmt das eigene `expires_at` der Order). |
| **`acme_nonces`** | `nonce` | Primärschlüssel - der eigene Nonce-Pool des ACME-Protokolls (`new-nonce`, Abschnitt 2.7.2), getrennt von `used_nonces` des klassischen Protokolls (Abschnitt 3.4). |
| | `created_at` | Wird bei jeder Ausgabe einer neuen Nonce opportunistisch bereinigt (älter als `acme_nonce_ttl_seconds`, `MANUAL.de.MD`, Abschnitt 5.1). |

Das Löschen eines ACME-Accounts (`cltmanager.py delete`, `MANUAL.de.MD`, Abschnitt 6.4/9.8) kaskadiert zuerst durch alle drei Order-bezogenen Tabellen - jede Zeile in `acme_processing_locks`/`acme_certificates`/`acme_orders`, die zu den Orders dieses Accounts gehört, wird innerhalb derselben Transaktion entfernt, bevor die Bereinigung von `client_certificate_relations` erfolgt, die das klassische Protokoll ohnehin durchführt.

### 3.7. acme_trust_grants

| Spalte | Typ | Anmerkungen |
|---|---|---|
| `id` | Integer, primary key, autoincrement | Worauf `clients.trust_grant_id` (Abschnitt 3.1) verweist. |
| `label` | Text, not null | Nur ein Name für Administratoren - wird dem ACME-Client selbst nie angezeigt und von ihm auch nie vorgelegt. |
| `eab_kid` | String, unique, nullable | Schlüssel-ID für External Account Binding nach RFC 8555 §7.3.4 (Abschnitt 2.7.5) - wird nur bei einem Grant der Methode `eab` gesetzt. |
| `eab_hmac_key_encrypted` | Text, nullable | Der EAB-HMAC-Schlüssel, im Ruhezustand verschlüsselt über `encrypt_for_storage()` in `common/db_crypto.py` - dasselbe Envelope, das auch `certificates.private_key` verwendet. Anders als ein Passwort muss dieser Schlüssel entschlüsselbar bleiben (die HMAC-Prüfung benötigt die echten Schlüssel-Bytes), daher wird er verschlüsselt und nie per Einweg-Hash gespeichert. |
| `contact_token_hash` | String, unique, nullable | SHA-256-Hex des rohen Tokens eines Grants der Contact-Token-Methode - wird nur bei dieser Methode gesetzt. Es ist immer nur ein Gleichheitsvergleich nötig, daher genügt ein Einweg-Hash (anders als beim EAB-Schlüssel oben). |
| `allowed_fqdns_pattern` | Text, not null | Kommagetrennte(s) Glob-Muster (`fnmatch`-Semantik - `*` passt auch über Punkte hinweg), das mit den fqdns eines `new-order`-Requests abgeglichen wird (Abschnitt 2.7.5), um zu entscheiden, ob dieser automatisch freigegeben wird. |
| `created_at` | DateTime, not null | |
| `expires_at` | DateTime, nullable | Optional - `NULL` bedeutet, dass der Grant nie von selbst abläuft. |
| `revoked_at` | DateTime, nullable | Zeitstempel des Soft-Revoke (`cltmanager.py acme_revoke_trust_grant`) - wird für die Audit-Historie aufbewahrt, statt die Zeile vollständig zu löschen. |
| `last_used_at`, `use_count` | DateTime, Integer | Werden jedes Mal hochgezählt, wenn der Grant tatsächlich einen Account automatisch bestätigt (nicht bei jedem Nachschlageversuch) - der Audit-Trail von `cltmanager.py acme_list_trust_grants`. |

Pro Zeile ist genau eines von `eab_kid`+`eab_hmac_key_encrypted` oder `contact_token_hash` gesetzt; dies wird in `create_acme_trust_grant()` in `common/database.py` durchgesetzt statt über eine DB-Constraint (einfacher und über alle drei Backends portabel). Beim Löschen in `clients` gibt es in dieser Richtung keine Kaskadierungsproblematik - `trust_grant_id` ist ein nullable FK *von* `clients` *auf* diese Tabelle, und ein Grant ist dafür ausgelegt, über viele Accounts/Geräte hinweg wiederverwendet zu werden, daher darf das Löschen eines Clients niemals den Grant berühren, über den er angelegt wurde.

---

---

## 4. Glossar der Statuscodes und Konstanten

| Wert | Bedeutung |
|---|---|
| `Client.status`: `registered` | Standardwert bei der Registrierung; auch der Wert, auf den `revoke` zurücksetzt (Abschnitt 2.4.1) |
| `Client.status`: `confirmed` | Wird durch `confirm` bzw. die Freigabe beim Onboarding gesetzt |
| `ClientCertificateRelation.status`: `0` | Ausstehender/nicht zugewiesener Request (Abschnitt 2.4.2) |
| `ClientCertificateRelation.status`: `1` | Freigegeben/aktiv - der Client darf dieses Zertifikat abrufen, sobald es ausgestellt ist |
| `Certificate.acme_provider`: `letsencrypt` / `buypass` / `google` / `zerossl` / `sslcom` | Bekannte ACME-CAs, die `crtrequest.py` auf ihre `--server`-Werte für Staging/Produktion abbildet (Abschnitt 2.4.5) |
| `Certificate.acme_provider`: `manual` | Dauerhaft von der Automatisierung durch `crtrequest.py` ausgeschlossen (Abschnitt 2.4.3) |
| `Certificate.acme_provider`: *(jeder andere Wert)* | Wird unverändert als rohe ACME-Directory-URL an `acme.sh --server` durchgereicht - kein bekanntes Staging-Gegenstück |
| `Certificate.is_staging` | Ob das aktuell gespeicherte Zertifikat aus der Staging-/Testumgebung der CA stammt (Abschnitt 2.4.5) |
| Nachrichten-`type`: `register` / `status` / `listcerts` / `request` / `response` / `congestion` | Protokoll-Nachrichtentypen der obersten Ebene (Abschnitt 2.2.3) - `congestion` ist definiert, wird vom Server derzeit aber nie tatsächlich gesendet |
| `request_type`: `certificate` / `certificates` / `info` / `retrieve` / `listcerts` / `version` | Untertyp einer `request`-Nachricht (Abschnitt 2.2.3) - `version` liefert die eigene Version des Servers, keine weiteren Daten |
| `client_version` / `server_version` | Informative Versionsfelder, die bei jedem `register`/`request` bzw. jeder `response` mitgeführt werden (Abschnitt 2.2.3) - keine Aushandlung der Protokollversion |
| `ClientCertificateRelation.last_download_at` / `.last_download_validity_end_date` | Wann/was ein Client zuletzt erfolgreich für ein bestimmtes Zertifikat abgerufen hat (Abschnitt 3.3) - `NULL` bedeutet nie heruntergeladen |
| `sslcrtsrv/PACKAGE_TYPE`-Marker: `deb` / `rpm` / `tarball` / `windows` | Der Pakettyp dieser Installation, beim Build eingebettet (Abschnitt 2.2.2) - fehlt bei einem Entwicklungs-Checkout vollständig |
| `Client.client_kind`: `custom` / `acme` | Klassische `scs-client`-Registrierung vs. ein über `scs-acme-server` angelegter ACME-Account (Abschnitt 2.7.1/3.1) |
| `AcmeOrder.status`: `pending` / `processing` / `valid` / `invalid` | Lebenszyklus einer ACME-Order (Abschnitt 3.6) - geht nie zurück; `invalid` ist ein Endzustand (abgelaufen oder `acme_max_issuance_attempts` ausgeschöpft) |
