---
name: repo-security-audit
description: Security-Audit des kompletten Repositorys mit vielen Agents – erst das ganze Repo anschauen, dann 15 Reviewer-Agents (höchstens 5 gleichzeitig) gezielt nach P0- und P1-Sicherheitslücken suchen lassen und jeden Fund von 3 unabhängigen Agents validieren lassen; am Ende ein Bericht nur mit bestätigten P0/P1-Funden. Verwende diesen Skill immer, wenn der Nutzer ein Security-Review, Sicherheits-Audit, einen Security-Check oder "kritische Sicherheitslücken finden" für das ganze Repo, Projekt oder die ganze Codebase möchte – auch wenn er nur "P0/P1", "Sicherheitsreview vom Repo" oder "check mal das Repo auf Lücken" schreibt. Nicht für ein Review nur des aktuellen Diffs, Branches oder Pull Requests.
---

# Repo-Security-Audit (nur P0/P1)

Der Ablauf hat drei feste Schritte. Er läuft als Workflow-Skript (`scripts/security-audit.workflow.js` in diesem Skill-Ordner), weil die Zahlen hart eingehalten werden sollen: Das Skript begrenzt die Parallelität im Code, statt sich darauf zu verlassen, dass Agents in der richtigen Anzahl gestartet werden.

1. **Map** – 1 Agent schaut das ganze Repo an (Stack, Einstiegspunkte für fremde Eingaben, Vertrauensgrenzen, Auth, Datenzugriff, Secrets, CI/CD) und teilt das Review in 15 Aufträge auf: Bereichs-Aufträge (ein Modul/Service je Reviewer) plus Querschnitts-Blickwinkel (z. B. Autorisierung über alle Routen, Secrets & Krypto, CI/CD).
2. **Review** – 15 Reviewer-Agents, **nie mehr als 5 gleichzeitig**. Jeder meldet nur P0/P1-Funde, die er von der Angreifer-Eingabe bis zur gefährlichen Stelle nachverfolgt hat.
   **Keine Duplikate:** Weil sich die Aufträge bewusst überschneiden, melden mehrere Reviewer oft dieselbe Lücke. Deshalb wird zweistufig zusammengeführt, *bevor* validiert wird: erst per Code (gleiche Datei, nahe Zeile), dann prüft 1 Agent inhaltlich, ob verschiedene Meldungen dieselbe Ursache mit demselben Fix haben (z. B. einmal am Endpunkt, einmal im DB-Helper gemeldet). Jede Lücke wird so nur einmal validiert und steht nur einmal im Bericht; die anderen Fundstellen bleiben als `relatedLocations` erhalten.
3. **Validate** – **jeder P0/P1-Fund wird von 3 Agents** unabhängig geprüft, jeder mit eigenem Blickwinkel: Erreichbarkeit (ist der Angriffspfad echt?), Schutzmaßnahmen (stoppt etwas den Angriff?), Schweregrad (ist es wirklich P0/P1?). Ein Fund gilt nur als bestätigt, wenn mindestens 2 von 3 ihn bestätigen. Auch die Validatoren laufen unter dem Limit von 5 gleichzeitig.

Alle Agents arbeiten nur lesend: keine Dateiänderungen, keine Installationen, kein Starten der Anwendung, keine Netzwerkzugriffe.

## Schritt 0: Vorbereitung

- **Repo-Wurzel bestimmen:** `git rev-parse --show-toplevel`, sonst das aktuelle Arbeitsverzeichnis. Liegt dort kein Projekt (leerer Ordner, kein Code), frag den Nutzer, welches Repo geprüft werden soll, statt einen leeren Ordner zu auditieren.
- **Fokus übernehmen:** Nennt der Nutzer Schwerpunkte ("besonders Auth", "die API unter src/api"), gib sie als `focus` mit.
- **Zahlen:** Standard ist 15 Reviewer / 5 parallel / 3 Validatoren. Nur ändern, wenn der Nutzer andere Zahlen nennt.
- **Kurz ankündigen**, in einem Satz: Es laufen 1 + 15 + 1 + 3 × (Anzahl eindeutiger Funde) Agents, höchstens 5 gleichzeitig; das kann je nach Repo-Größe eine Weile dauern.

## Schritt 1: Workflow starten

Rufe das `Workflow`-Tool auf mit:

- `scriptPath`: absoluter Pfad zu `scripts/security-audit.workflow.js` im Basisordner dieses Skills (der Basisordner steht oben, wenn der Skill geladen wird)
- `args` als echtes JSON-Objekt (nicht als String):
  ```json
  { "root": "<absoluter Repo-Pfad>", "reviewers": 15, "maxParallel": 5, "validators": 3, "focus": "<Fokus oder leer>" }
  ```

Dass der Nutzer diesen Skill aufruft, ist seine Zustimmung zu diesem Multi-Agent-Workflow. Der Workflow läuft im Hintergrund; warte auf die Abschluss-Benachrichtigung, statt zu pollen oder nebenbei eigene Review-Agents zu starten (sonst wäre das Limit von 5 gleichzeitig nicht mehr gewährleistet).

## Schritt 2: Bericht schreiben

Das Ergebnis des Workflows ist ein Objekt mit `config`, `overview`, `excluded`, `assignments` (mit `completed`), `stats`, `confirmed`, `unverified`, `downgraded`, `refuted`.

Schreibe den Bericht in der Sprache des Nutzers als `SECURITY-AUDIT-<JJJJ-MM-TT>.md` in die Repo-Wurzel und fasse ihn im Chat kurz zusammen (Anzahl P0/P1, die P0-Funde mit Datei:Zeile, Pfad zur Datei). Aufbau:

```markdown
# Security-Audit <Repo-Name> – <Datum>

## Ergebnis
| Schweregrad | Bestätigt |
|---|---|
| P0 | n |
| P1 | n |
Geprüft von 15 Reviewern, jeder Fund von 3 Validatoren. <stats.rawFindings> Meldungen → <stats.uniqueCandidates> eindeutige Kandidaten (<stats.duplicatesMerged> Duplikate zusammengeführt) → <bestätigt> bestätigt.

## P0 – kritisch
### F01 – <Titel>
- **Ort:** `datei:zeile`
- **Weitere Fundstellen derselben Lücke:** (nur falls `relatedLocations` nicht leer)
- **Kategorie:** <Kategorie/CWE>
- **Angriffspfad:** <Quelle → … → Senke>
- **Voraussetzungen:** …
- **Auswirkung:** …
- **Behebung:** …
- **Validierung:** <confirmations> bestätigt (<Kurzbegründung aus den Stimmen>)

## P1 – hoch
(gleiches Format)

## Nicht validierbar
(nur falls `unverified` nicht leer: Funde, bei denen Validatoren ausgefallen sind – diese von Hand prüfen)

## Verworfen
- Widerlegt: <Anzahl> – je eine Zeile: Titel, `datei:zeile`, Grund in einem Halbsatz
- Auf P2 oder tiefer herabgestuft: <Anzahl> – je eine Zeile

## Abdeckung
Kurzer Überblick aus `overview`, dann die 15 Aufträge (Nr., Titel, Scope). Aufträge mit `completed: false` deutlich markieren: Diese Bereiche wurden nicht geprüft. `excluded` in einer Zeile.
```

Worauf es beim Bericht ankommt:

- **Nur bestätigte Funde im Hauptteil**, P0 vor P1, Schweregrad = `finalSeverity`. Der Wert des Berichts liegt darin, dass jeder Eintrag dreifach geprüft ist – füge deshalb keine eigenen, nicht validierten Funde hinzu. Fällt dir beim Schreiben selbst etwas auf, erwähne es im Chat als Hinweis, nicht im Bericht.
- **Keine Duplikate:** Jede Lücke steht genau einmal im Bericht. Das Skript führt Duplikate schon zusammen; prüfe trotzdem vor dem Schreiben, ob zwei bestätigte Einträge dieselbe Ursache haben (gleiche Stelle, gleicher Fix). Wenn ja, fasse sie zu einem Eintrag mit dem höheren Schweregrad zusammen und liste die zweite Stelle unter „Weitere Fundstellen“. Gleiche Schwachstellen-Art an unabhängigen Stellen, die jeweils einen eigenen Fix brauchen, sind keine Duplikate und bleiben getrennt.
- **Verworfenes nur knapp**: eine Zeile pro Fund reicht. So bleibt nachvollziehbar, was geprüft wurde, ohne den Bericht mit Falschmeldungen zu füllen.
- **Lücken offen benennen**: ausgefallene Reviewer (`stats.failedReviewers`) und nicht validierbare Funde gehören sichtbar in den Bericht – sonst sieht es so aus, als sei alles abgedeckt.
- **Keine Secrets im Klartext**, auch nicht im Chat: höchstens die ersten 4 Zeichen, dann `…`.
- **Nichts committen oder pushen.** Sag dem Nutzer, dass die Berichtsdatei Details zu Schwachstellen enthält und nicht in ein öffentliches Repo gehört.

## Schweregrade (Kurzfassung)

- **P0 – kritisch:** ohne oder mit minimalen Rechten aus der Ferne ausnutzbar; Folge z. B. Remote Code Execution, Authentifizierungs-Umgehung, Account-Übernahme, Zugriff auf Daten anderer Nutzer/Mandanten im großen Stil, Injection mit Daten- oder Systemzugriff, echte Produktions-Secrets im Repo.
- **P1 – hoch:** real ausnutzbar mit erheblicher Wirkung, aber mit Voraussetzung (Account, realistische Konfiguration, Nutzerinteraktion); z. B. Rechteausweitung, IDOR auf sensible Daten, Stored XSS, SSRF ins interne Netz, Path Traversal, unsichere Deserialisierung, fehlende Autorisierung auf Admin-Endpunkten, kaputte Krypto für Passwörter/Tokens, CI/CD-Injection.
- **Nicht melden (P2 und tiefer):** fehlende Security-Header, rein theoretische Probleme ohne konkreten Angriffspfad, Best-Practice-Hinweise, veraltete Abhängigkeiten ohne nachgewiesen erreichbaren verwundbaren Code, Probleme nur in Tests/Beispielen/totem Code.

Die vollständigen Definitionen, die die Agents bekommen, stehen in der Konstante `SEVERITY` im Skript.

## Falls das Workflow-Tool nicht verfügbar ist

Dann denselben Ablauf mit dem `Agent`-Tool nachbauen und das Limit selbst einhalten. Nimm die Prompts und Schweregrad-Definitionen aus dem Skript als Vorlage (lies es dafür):

1. Einen Agent zum Kartieren starten, auf sein Ergebnis warten.
2. Die 15 Reviewer im Hintergrund starten, **höchstens 5 Agent-Aufrufe gleichzeitig**: erst 5 starten, dann für jeden fertigen genau einen neuen nachschieben.
3. Duplikate entfernen: erst gleiche Datei + nahe Zeile zusammenführen, dann einen Agent prüfen lassen, welche der übrigen Meldungen dieselbe Ursache mit demselben Fix haben, und diese ebenfalls zusammenführen.
4. Pro Fund 3 Validatoren mit den drei Blickwinkeln, ebenfalls nie mehr als 5 gleichzeitig. Bestätigt bei mindestens 2 von 3.
5. Bericht wie oben.
