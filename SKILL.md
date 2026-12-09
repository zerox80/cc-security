---
name: repo-security-audit
description: Security-Audit des kompletten Repositorys mit vielen Agents – erst das ganze Repo anschauen, dann 15 Reviewer-Agents (höchstens 1 gleichzeitig) gezielt nach P0- und P1-Sicherheitslücken suchen lassen und jeden Fund von 3 unabhängigen Agents validieren lassen; am Ende ein Bericht nur mit bestätigten P0/P1-Funden. Verwende diesen Skill immer, wenn der Nutzer ein Security-Review, Sicherheits-Audit, einen Security-Check oder "kritische Sicherheitslücken finden" für das ganze Repo, Projekt oder die ganze Codebase möchte – auch wenn er nur "P0/P1", "Sicherheitsreview vom Repo" oder "check mal das Repo auf Lücken" schreibt. Nicht für ein Review nur des aktuellen Diffs, Branches oder Pull Requests.
---

# Repo-Security-Audit (nur P0/P1)

Der Ablauf hat drei feste Schritte. Er läuft als Workflow-Skript (`scripts/security-audit.workflow.js` in diesem Skill-Ordner), weil die Zahlen hart eingehalten werden sollen: Das Skript begrenzt die Parallelität im Code, statt sich darauf zu verlassen, dass Agents in der richtigen Anzahl gestartet werden.

1. **Map** – 1 Agent schaut das ganze Repo an (Stack, Einstiegspunkte für fremde Eingaben, Vertrauensgrenzen, Auth, Datenzugriff, Secrets, CI/CD) und teilt das Review in 15 Aufträge auf: Bereichs-Aufträge (ein Modul/Service je Reviewer) plus Querschnitts-Blickwinkel (z. B. Autorisierung über alle Routen, Secrets & Krypto, CI/CD).
2. **Review** – 15 Reviewer-Agents, **nie mehr als 1 gleichzeitig**. Jeder meldet nur P0/P1-Funde, die er von der Angreifer-Eingabe bis zur gefährlichen Stelle nachverfolgt hat.
   **Keine Duplikate:** Weil sich die Aufträge bewusst überschneiden, melden mehrere Reviewer oft dieselbe Lücke. Deshalb wird zweistufig zusammengeführt, *bevor* validiert wird: erst per Code (gleiche Datei, nahe Zeile), dann prüft 1 Agent inhaltlich, ob verschiedene Meldungen dieselbe Ursache mit demselben Fix haben (z. B. einmal am Endpunkt, einmal im DB-Helper gemeldet). Jede Lücke wird so nur einmal validiert und steht nur einmal im Bericht; die anderen Fundstellen bleiben als `relatedLocations` erhalten.
3. **Validate** – **jeder P0/P1-Fund wird von 3 Agents** unabhängig geprüft, jeder mit eigenem Blickwinkel: Erreichbarkeit (ist der Angriffspfad echt?), Schutzmaßnahmen (stoppt etwas den Angriff?), Schweregrad (ist es wirklich P0/P1?). Ein Fund gilt nur als bestätigt, wenn mindestens 2 von 3 ihn bestätigen. Auch die Validatoren laufen unter dem Limit von 1 gleichzeitig.

Alle Agents arbeiten nur lesend: keine Dateiänderungen, keine Installationen, kein Starten der Anwendung, keine Netzwerkzugriffe. Geschrieben wird nur von dir selbst, und nur in den Ablageordner.

## Ablage: alles nach `<Repo>/.claude/security-audit/`

Jede Datei, die bei diesem Skill entsteht, liegt in genau einem Ordner: `.claude/security-audit/` im geprüften Repo. Nichts in die Repo-Wurzel, nichts in Temp-, Scratch- oder Sitzungsordner, nichts ins Home-Verzeichnis – auch keine Zwischenstände oder Notizen. So findet der Nutzer jedes Audit später im Repo wieder, egal in welcher Sitzung es lief, und die Repo-Wurzel bleibt sauber. Das gilt genauso für den Ablauf ohne Workflow-Tool.

| Datei | Inhalt |
|---|---|
| `SECURITY-AUDIT-<JJJJ-MM-TT>.md` | der Bericht (Schritt 2) |
| `SECURITY-AUDIT-<JJJJ-MM-TT>.json` | das Ergebnisobjekt des Workflows, vollständig und unverändert |

Die JSON-Datei gibt es, weil der Bericht Verworfenes nur in einer Zeile nennt: In ihr stehen alle Stimmen und Begründungen der Validatoren. So lässt sich später nachvollziehen, warum ein Fund verworfen wurde, und ein Folgeschritt (z. B. `ghsa-report`) kann darauf aufbauen, ohne das Audit neu zu starten. Deshalb nicht kürzen und nicht zusammenfassen.

- **Welcher Ordner:** Im Normalfall die Repo-Wurzel aus Schritt 0. Läuft die Sitzung in einem Git-Worktree, gehört der Ordner ins Haupt-Repo – der Worktree wird irgendwann gelöscht, und das Audit wäre dann weg. Das Haupt-Repo liefert `git rev-parse --path-format=absolute --git-common-dir`: Endet die Ausgabe auf `/.git`, ist der Ordner darüber das Haupt-Repo. In allen anderen Fällen (Submodul, Bare-Repo, kein Git) bleibt es bei der Repo-Wurzel aus Schritt 0. Geprüft wird weiterhin der Code des Worktrees – nur die Ablage wandert. Lässt sich im Haupt-Repo nicht schreiben, nimm `.claude/security-audit/` im Worktree und sag dem Nutzer, dass die Dateien mit dem Worktree verschwinden.
- **Nichts überschreiben:** Gibt es für heute schon ein Audit, hänge `-2`, `-3` … an (bei beiden Dateien gleich). Ältere Audits bleiben liegen; sie sind der Verlauf.
- **Aus Git heraushalten:** `.claude/` wird in vielen Repos mit eingecheckt, die Audit-Dateien dürfen das nicht. Prüfe mit `git -C <Repo> check-ignore -q .claude/security-audit/x` (Exit-Code 0 = wird schon ignoriert). Falls nicht, hänge die Zeile `.claude/security-audit/` an die Datei an, die `git -C <Repo> rev-parse --path-format=absolute --git-path info/exclude` ausgibt. Diese Datei ist rein lokal; die `.gitignore` bleibt unangetastet, damit im Repo keine Änderung entsteht, die der Nutzer nicht bestellt hat.

## Schritt 0: Vorbereitung

- **Repo-Wurzel bestimmen:** `git rev-parse --show-toplevel`, sonst das aktuelle Arbeitsverzeichnis. Liegt dort kein Projekt (leerer Ordner, kein Code), frag den Nutzer, welches Repo geprüft werden soll, statt einen leeren Ordner zu auditieren.
- **Ablageordner vorbereiten:** Den Ordner nach den Regeln aus „Ablage“ bestimmen, anlegen und aus Git heraushalten – jetzt und nicht erst am Ende, damit ein Problem (kein Schreibrecht, falscher Pfad) auffällt, bevor die Agents gelaufen sind.
- **Fokus übernehmen:** Nennt der Nutzer Schwerpunkte ("besonders Auth", "die API unter src/api"), gib sie als `focus` mit.
- **Zahlen:** Standard ist 15 Reviewer / 1 parallel / 3 Validatoren. Nur ändern, wenn der Nutzer andere Zahlen nennt.
- **Kurz ankündigen**, in einem Satz: Es laufen 1 + 15 + 1 + 3 × (Anzahl eindeutiger Funde) Agents, höchstens 1 gleichzeitig; das kann je nach Repo-Größe eine Weile dauern. Das Ergebnis landet in `.claude/security-audit/` im Repo.

## Schritt 1: Workflow starten

Rufe das `Workflow`-Tool auf mit:

- `scriptPath`: absoluter Pfad zu `scripts/security-audit.workflow.js` im Basisordner dieses Skills (der Basisordner steht oben, wenn der Skill geladen wird)
- `args` als echtes JSON-Objekt (nicht als String):
  ```json
  { "root": "<absoluter Repo-Pfad>", "reviewers": 15, "maxParallel": 1, "validators": 3, "focus": "<Fokus oder leer>" }
  ```

Dass der Nutzer diesen Skill aufruft, ist seine Zustimmung zu diesem Multi-Agent-Workflow. Der Workflow läuft im Hintergrund; warte auf die Abschluss-Benachrichtigung, statt zu pollen oder nebenbei eigene Review-Agents zu starten (sonst wäre das Limit von 1 gleichzeitig nicht mehr gewährleistet).

**Gruppen statt Nachrücken.** Der Workflow startet höchstens so viele Agents, wie das Limit erlaubt, und wartet, bis alle Agents dieser Gruppe fertig sind, bevor er die nächste Gruppe startet. Ist einer fertig und der andere noch nicht, rückt niemand nach. Laufende Agents werden nicht abgebrochen; gestoppt wird nur, wenn der Nutzer ausdrücklich stoppen sagt.

## Schritt 2: Ergebnis ablegen und Bericht schreiben

Das Ergebnis des Workflows ist ein Objekt mit `config`, `overview`, `excluded`, `assignments` (mit `completed`), `stats`, `confirmed`, `unverified`, `downgraded`, `refuted`.

Beide Dateien kommen in den Ablageordner aus Schritt 0 (`<Repo>/.claude/security-audit/`), nirgendwo sonst hin:

1. Zuerst das Ergebnisobjekt als `SECURITY-AUDIT-<JJJJ-MM-TT>.json` – so sind die Rohdaten gesichert, auch wenn beim Bericht etwas schiefgeht.
2. Dann den Bericht in der Sprache des Nutzers als `SECURITY-AUDIT-<JJJJ-MM-TT>.md`.

Fasse den Bericht im Chat kurz zusammen (Anzahl P0/P1, die P0-Funde mit Datei:Zeile, Pfade zu beiden Dateien). Aufbau des Berichts:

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
- **Keine Secrets im Klartext**, weder im Bericht noch im Chat noch in der JSON-Datei: höchstens die ersten 4 Zeichen, dann `…`. Hat ein Agent doch einen Wert ausgeschrieben, kürze ihn auch in der JSON-Datei – das ist die einzige Ausnahme von „unverändert“.
- **Nichts committen oder pushen.** Der Ablageordner ist von Git ausgenommen (siehe „Ablage“). Sag dem Nutzer trotzdem, dass die Dateien Details zu Schwachstellen enthalten und nicht in ein öffentliches Repo gehören.

## Schweregrade (Kurzfassung)

- **P0 – kritisch:** ohne oder mit minimalen Rechten aus der Ferne ausnutzbar; Folge z. B. Remote Code Execution, Authentifizierungs-Umgehung, Account-Übernahme, Zugriff auf Daten anderer Nutzer/Mandanten im großen Stil, Injection mit Daten- oder Systemzugriff, echte Produktions-Secrets im Repo.
- **P1 – hoch:** real ausnutzbar mit erheblicher Wirkung, aber mit Voraussetzung (Account, realistische Konfiguration, Nutzerinteraktion); z. B. Rechteausweitung, IDOR auf sensible Daten, Stored XSS, SSRF ins interne Netz, Path Traversal, unsichere Deserialisierung, fehlende Autorisierung auf Admin-Endpunkten, kaputte Krypto für Passwörter/Tokens, CI/CD-Injection.
- **Nicht melden (P2 und tiefer):** fehlende Security-Header, rein theoretische Probleme ohne konkreten Angriffspfad, Best-Practice-Hinweise, veraltete Abhängigkeiten ohne nachgewiesen erreichbaren verwundbaren Code, Probleme nur in Tests/Beispielen/totem Code.

Die vollständigen Definitionen, die die Agents bekommen, stehen in der Konstante `SEVERITY` im Skript.

## Falls das Workflow-Tool nicht verfügbar ist

Dann denselben Ablauf mit dem `Agent`-Tool nachbauen und das Limit selbst einhalten. Nimm die Prompts und Schweregrad-Definitionen aus dem Skript als Vorlage (lies es dafür):

1. Einen Agent zum Kartieren starten, auf sein Ergebnis warten.
2. Die 15 Reviewer im Hintergrund starten, **höchstens 1 Agent-Aufruf gleichzeitig**: erst einen starten, dann nach dessen Ende den nächsten.
3. Duplikate entfernen: erst gleiche Datei + nahe Zeile zusammenführen, dann einen Agent prüfen lassen, welche der übrigen Meldungen dieselbe Ursache mit demselben Fix haben, und diese ebenfalls zusammenführen.
4. Pro Fund 3 Validatoren mit den drei Blickwinkeln, ebenfalls nie mehr als 1 gleichzeitig. Bestätigt bei mindestens 2 von 3.
5. Bericht und Ablage wie oben: beide Dateien nach `<Repo>/.claude/security-audit/`. Die JSON-Datei baust du aus den Agent-Ergebnissen im selben Format wie das Workflow-Ergebnis.
