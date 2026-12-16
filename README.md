# Kerlapse_Beta

Hier ist die aktualisierte README.md inklusive Lizenz- und Copyright-Abschnitt (Copyright (c) 2026 KernelKatio) für dein Repository Kerlapse_Beta:
# KERLAPSE 14.22 — WebKit Diagnostic Console & C2 Server

Browser-Userland-Diagnosekonsole (`Kerlapse_beta3_2.html`) und lokaler C2-/Proxy-Server (`c2.py`) zur Zustandsbeobachtung, Laufzeit- und API-Diagnose, M5-2w-Read-Back-Prüfung, CVE-Verwaltung und Testprotokollierung im Umfeld von PlayStation 5 Firmware 14.22[span_2](start_span)[span_2](end_span).

> **Hinweis:** Dieses Projekt dient ausschließlich der Diagnose, Zustandsmessung und Dokumentation. Exploit- und Speicherzugriffs-Primitives sind auf `BLOCKED` bzw. Diagnose-/Info-Ausgaben beschränkt[span_3](start_span)[span_3](end_span).

---

## Überblick

Das Setup trennt die Steuerung und Protokollierung auf dem Host-Server (`c2.py`) von der Beobachtungs- und Diagnose-Oberfläche im Browser (`Kerlapse_beta3_2.html`). Über `/get_command` lassen sich Befehle an den Client übergeben, während `/send_result` Rückmeldungen, Diagnose-Snapshots und Ereignisdaten entgegennimmt und in `ps5_log.txt` protokolliert[span_4](start_span)[span_4](end_span).

---

## Projektstruktur (`/mnt/kerlapse`)

* `c2.py` — HTTP/HTTPS-Server auf Port `8080` mit interaktiver `C2>`-Shell, `/get_command`, `/send_result`, Domain-Filter im `CONNECT`-Handler und Log-Datei (`ps5_log.txt`)[span_5](start_span)[span_5](end_span).
* `Kerlapse_beta3_2.html` — Eigenständige Diagnose- und Testkonsole (Legacy-Tools, Stage-Steuerung, KerlapseDebug, AddrofProbe, Primitives, M5-2w, CVE-Abgleich, CVE PoC Scanner, Testzentrum/Lab, Session Terminal & Status).
* `diagnose.html` / `Kerlapse_beta3.html` — Alternative bzw. Fallback-HTML-Dokumente für die Auslieferung durch den Server[span_6](start_span)[span_6](end_span).
* `ps5_log.txt` — Protokolldatei mit Zeitstempeln für eingehende `/send_result`-Einträge[span_7](start_span)[span_7](end_span).
* `cert.pem` / `key.pem` — Selbstsigniertes TLS-Zertifikat für `CONNECT`-Verbindungen (wird bei Bedarf automatisch generiert)[span_8](start_span)[span_8](end_span).

---

## Inbetriebnahme

### 1. C2-Server starten

```bash
python3 c2.py

Der Server startet auf Port 8080, prüft die verfügbare HTML-Datei und öffnet die C2>-Konsole.
2. Oberfläche im Browser laden
 * Die Konsole über den Testserver aufrufen.
 * Bei Bedarf Shell Polling: ON aktivieren oder einzelne Abfragen über Poll Once auslösen.
 * Rückmeldungen über /send_result erscheinen direkt im Terminal und werden in /mnt/kerlapse/ps5_log.txt gespeichert.
Befehlsreferenz (C2>)
Kurzkommandos
| Befehl | Beschreibung |
|---|---|
| ua | Gibt navigator.userAgent aus |
| alias exists | Prüft das Vorhandensein von victim und alias |
| spray len | Gibt die Anzahl der Einträge in _verify_spray zurück |
| victimIdx | Zeigt victimIdx sowie die erfassten Trefferindizes |
| classes | Gibt Konstruktornamen von victim und alias sowie die Spray-Länge aus |
| state alias / state victim | Liest den aktuellen Zustand des jeweiligen Kontexts |
| m5 / m5_16 | Führt runM5Fixed(false, true) bzw. runM5Fixed(true, true) aus |
| bugs / scans | Listet gespeicherte CVE-Einträge bzw. Scan-Ergebnisse auf |
| cve CVE-XXXX-XXXXX | Führt scan_one für die angegebene CVE-ID aus |
| logtail / logclear | Zeigt die letzten Log-Zeilen an bzw. leert das Debug-Log |
Eval- und JSON-Aufrufe
eval navigator.userAgent

{"fn":"bug_list","args":[]}

{"fn":"scan_results","args":[]}

{"fn":"log_tail","args":[20]}

Diagnose-Snippets
RE_CHK (Kurz-Zustandscheck)
(()=>{const st=window.klConsoleV7?.state||{};const msg='RE_CHK:'+JSON.stringify({status:st.status,alias:st.alias,victimIdx:st.victimIdx,sprayLen:st.sprayLen,poolLen:(window._addrof_pool||[]).length,lastLines:(st.lines||[]).slice(-4)});if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return msg;})()

DIAG3 (Zustandsschnappschuss)
(()=>{const st=window.klConsoleV7?.state||{};const snap={t:Date.now(),status:st.status||null,mode:st.mode||null,alias:!!window.alias,victim:!!window.victim,victimIdx:window.__victimIdx??-1,sprayLen:(window._verify_spray||[]).length,poolLen:(window._addrof_pool||[]).length};window._diagLast=snap;const msg='DIAG3:'+JSON.stringify(snap);if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return snap;})()

RE_DIFF (Zustandsvergleich)
(()=>{const prev=window._diagLast||{};const cur={alias:!!window.alias,victim:!!window.victim,victimIdx:window.__victimIdx??-1,sprayLen:(window._verify_spray||[]).length,poolLen:(window._addrof_pool||[]).length};const diff={changed:Object.keys(cur).filter(k=>prev[k]!==cur[k]),prev,cur};const msg='RE_DIFF:'+JSON.stringify(diff);if(navigator.sendBeacon)navigator.sendBeacon('/send_result',msg);return diff;})()

Persistenz (localStorage)
 * kl_v7_session_id — Session-Kennung (KL7-...)
 * kerlapse_v8_bugs — CVE-Einträge und Statuswerte (unknown, OPEN, PATCHED)
 * kerlapse_scan_results — Ergebnisse des CVE PoC Scanners
 * kerlapse_lab_history — Mess- und Notizverlauf aus dem Testzentrum (API-Inventar, Speicher, GC-Probe, UAF-Diagnose ×5, Notizen)
Lizenz & Copyright
Copyright (c) 2026 KernelKatio. Alle Rechte vorbehalten.
Dieses Repository wird zu Forschungs-, Analyse- und Dokumentationszwecken bereitgestellt. Die Weitergabe, Änderung und Verwendung der enthaltenen Skripte und Diagnosewerkzeuge erfolgt ohne Gewährleistung jeglicher Art.

Falls du stattdessen eine bestimmte Open-Source-Lizenz (wie MIT oder Apache-2.0) im Lizenzblock verwenden möchtest, sag einfach kurz Bescheid.

