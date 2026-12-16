# KERLAPSE 14.22 — WebKit Diagnostic Console & C2 Server

Browser-Userland-Diagnosekonsole (`index.html` / `Kerlapse_beta3.html`) und lokaler C2-/Proxy-Server (`c2.py`) zur Zustandsbeobachtung, Laufzeit- und API-Diagnose, M5-2w-Read-Back-Prüfung, CVE-Verwaltung und Testprotokollierung im Umfeld von PlayStation 5 Firmware 14.22.

> **Hinweis:** Dieses Projekt dient ausschließlich der Diagnose, Zustandsmessung und Dokumentation. Exploit- und Speicherzugriffs-Primitives sind auf `BLOCKED` bzw. Diagnose-/Info-Ausgaben beschränkt.

---

## Überblick

Das Setup trennt die Steuerung und Protokollierung auf dem Host-Server (`c2.py`) von der Beobachtungs- und Diagnose-Oberfläche im Browser (`index.html` / `Kerlapse_beta3.html`). Über `/get_command` lassen sich Befehle an den Client übergeben, während `/send_result` Rückmeldungen, Diagnose-Snapshots und Ereignisdaten entgegennimmt und in `ps5_log.txt` protokolliert.

**Wichtig zur Trennung:**
- **GitHub Pages** liefert nur die statische HTML-Konsole aus (Ansicht/Doku).
- Für `/get_command`, `/send_result`, Proxy und Logging muss **`c2.py` lokal** laufen.

---

## Projektstruktur

| Datei | Beschreibung |
|---|---|
| `index.html` | Browser-Diagnosekonsole (identisch mit `Kerlapse_beta3.html`) |
| `Kerlapse_beta3.html` | Original-/Fallback-Konsole |
| `c2.py` | Lokaler HTTP/HTTPS-Server auf Port `8080` mit `C2>`-Shell, `/get_command`, `/send_result`, Domain-Filter im `CONNECT`-Handler und Logging |
| `ps5_log.txt` | Protokolldatei mit Zeitstempeln |
| `cert.pem` / `key.pem` | Selbstsigniertes TLS-Zertifikat für `CONNECT`-Verbindungen (lokal erzeugen) |

---

## 1. Voraussetzungen

- Python 3
- OpenSSL
- Rechner oder iPhone (z. B. iSH) im selben Netzwerk wie die PS5
- PS5 Firmware 14.22 für Testläufe

---

## 2. Eigene Zertifikate & Keys erzeugen

Im Projektordner:

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout key.pem \
  -out cert.pem \
  -days 365 -nodes \
  -subj "/CN=manuals.playstation.net"
```

- `cert.pem` — öffentliches Zertifikat
- `key.pem` — privater Schlüssel

Falls die Dateien fehlen, kann `c2.py` sie beim Start automatisch erzeugen.

---

## 3. C2-Server starten

```bash
python3 c2.py
```

Der Server:
- startet auf Port `8080`
- prüft/liefert die verfügbare HTML-Datei (`index.html` bzw. `Kerlapse_beta3.html`)
- öffnet die `C2>`-Konsole
- speichert `/send_result`-Eingänge in `ps5_log.txt`

---

## 4. PS5 mit dem Proxy verbinden

1. PS5 → **Einstellungen** → **Netzwerk** → **Internetverbindung einrichten** → **Benutzerdefiniert**
2. Proxy verwenden: **Ja**
3. Proxy-Adresse: `<IP des Rechners/iPhone>`
4. Port: `8080`
5. Verbindung testen und speichern
6. Auf der PS5 im Browser öffnen: `https://manuals.playstation.net`

Wenn alles passt, erscheint die KERLAPSE-Konsole und der C2 meldet den geladenen Payload.

---

## 5. Oberfläche & Bedienung

- **Shell Polling: ON** aktivieren oder einzelne Abfragen über **Poll Once** auslösen.
- Rückmeldungen über `/send_result` erscheinen im Terminal und werden in `ps5_log.txt` gespeichert.
- Empfohlene Reihenfolge:
  1. Seite laden, Shell Polling zunächst **OFF**
  2. `uaf`
  3. `spray`
  4. `scan`
  5. `victimIdx` / `alias exists` / `spray len`
  6. `checkall` / `dep` (bestätigt: Primitives bleiben `BLOCKED`)
- Immer **einen Befehl senden und auf `[PS5 OUTPUT]` warten**.

---

## 6. Befehlsreferenz (`C2>`)

### Kurzkommandos

| Befehl | Beschreibung |
|---|---|
| `ua` | Gibt `navigator.userAgent` aus |
| `alias exists` | Prüft das Vorhandensein von `victim` und `alias` |
| `spray len` | Gibt die Anzahl der Einträge in `_verify_spray` zurück |
| `victimIdx` | Zeigt `victimIdx` sowie die erfassten Trefferindizes |
| `classes` | Gibt Konstruktornamen von `victim` und `alias` sowie die Spray-Länge aus |
| `state alias` / `state victim` | Liest den aktuellen Zustand des jeweiligen Kontexts |
| `m5` / `m5_16` | Führt `runM5Fixed(false, true)` bzw. `runM5Fixed(true, true)` aus |
| `bugs` / `scans` | Listet gespeicherte CVE-Einträge bzw. Scan-Ergebnisse auf |
| `cve CVE-XXXX-XXXXX` | Führt `scan_one` für die angegebene CVE-ID aus |
| `logtail` / `logclear` | Zeigt die letzten Log-Zeilen an bzw. leert das Debug-Log |
| `uaf` | Canvas2D-UAF-Trigger (`desynchronized`-Getter-Reentrancy) |
| `spray` | 100× 1×1-Canvas (768-B-Slot-Reclaim) |
| `scan` | Prüft, welcher Canvas recycelt wurde |
| `checkall` / `dep` | Zeigt Abhängigkeitsstatus der Primitives (erwartet `BLOCKED`) |

### Eval- und JSON-Aufrufe

```text
eval navigator.userAgent
```

```json
{"fn":"bug_list","args":[]}
```

```json
{"fn":"scan_results","args":[]}
```

```json
{"fn":"log_tail","args":[20]}
```

---

## 7. Diagnose-Snippets

### `RE_CHK` (Kurz-Zustandscheck)

```js
(()=>{const st=window.klConsoleV7?.state||{};const msg='RE_CHK:'+JSON.stringify({status:st.status,alias:st.alias,victimIdx:st.victimIdx,sprayLen:st.sprayLen,poolLen:(window._addrof_pool||[]).length,lastLines:(st.lines||[]).slice(-4)});if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return msg;})()
```

### `DIAG3` (Zustandsschnappschuss)

```js
(()=>{const st=window.klConsoleV7?.state||{};const snap={t:Date.now(),status:st.status||null,mode:st.mode||null,alias:!!window.alias,victim:!!window.victim,victimIdx:window.__victimIdx??-1,sprayLen:(window._verify_spray||[]).length,poolLen:(window._addrof_pool||[]).length};window._diagLast=snap;const msg='DIAG3:'+JSON.stringify(snap);if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return snap;})()
```

### `RE_DIFF` (Zustandsvergleich)

```js
(()=>{const prev=window._diagLast||{};const cur={alias:!!window.alias,victim:!!window.victim,victimIdx:window.__victimIdx??-1,sprayLen:(window._verify_spray||[]).length,poolLen:(window._addrof_pool||[]).length};const diff={changed:Object.keys(cur).filter(k=>prev[k]!==cur[k]),prev,cur};const msg='RE_DIFF:'+JSON.stringify(diff);if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return diff;})()
```

---

## 8. Persistenz (`localStorage`)

- `kl_v7_session_id` — Session-Kennung (`KL7-...`)
- `kerlapse_v8_bugs` — CVE-Einträge und Statuswerte (`unknown`, `OPEN`, `PATCHED`)
- `kerlapse_scan_results` — Ergebnisse des CVE-PoC-Scanners
- `kerlapse_lab_history` — Mess- und Notizverlauf aus dem Testzentrum (API-Inventar, Speicher, GC-Probe, UAF-Diagnose ×5, Notizen)

---

## 9. Bekannte Einschränkungen (FW 14.22)

- `ENABLE_JIT=0` → nur LLInt, kein WebAssembly
- WebGL1/WebGPU/OffscreenCanvas/SharedArrayBuffer/IndexedDB nicht nutzbar
- Große `getImageData`-Aufrufe (>2×2) oder Serien-`save()` auf dem UAF-Kontext können OOM auslösen
- Nach OOM hilft nur ein harter Neustart der PS5 (kein reiner Seiten-Reload)
- GitHub Pages hostet nur die statische `index.html`; `/get_command` und `/send_result` benötigen den lokalen `c2.py`

---

## Lizenz & Copyright

Copyright (c) 2026 KernelKatio. Alle Rechte vorbehalten.

Dieses Repository wird zu Forschungs-, Analyse- und Dokumentationszwecken bereitgestellt. Die Weitergabe, Änderung und Verwendung der enthaltenen Skripte und Diagnosewerkzeuge erfolgt ohne Gewährleistung jeglicher Art.
