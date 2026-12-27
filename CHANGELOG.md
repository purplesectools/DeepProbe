# Changelog

## 2.5.1

- **IP reputation works without any key.** Online feeds are now configured in `feeds.yaml`
  (URL, weight, meaning). Defaults: Spamhaus DROP (CIDR blocks), Feodo Tracker, blocklist.de and the
  Tor exit list, plus ThreatFox when a free abuse.ch Auth-Key is set. SSLBL was removed: abuse.ch
  deprecated it on 2025-01-03 and it is empty (thanks to the reporter of the feeds issue).
- **Per-IP lookups without a key:** AlienVault OTX community reports (several reports = Suspicious,
  never Malicious on their own; OTX's allowlist marks known-good addresses) and GreyNoise
  (malicious / benign scanner / known business service). Free GreyNoise and OTX keys can be added in
  Settings. A service that rate-limits or fails is switched off for the rest of the scan; each IP is
  looked up once per scan. Known business services and allowlisted addresses are rated "Benign".
- **Correctness:** a connection to an address rated only *Suspicious* is no longer "confirmed attack
  behaviour"; confirmation needs a source rating it Malicious.
- Each match carries what it means ("ReputationMeaning", e.g. "Tor exit node", "seen attacking"),
  and attacker/anonymiser lists score lower than C2 lists. The feed cache is refreshed when
  `feeds.yaml` changes. Example optional feed (NetAPI honeypot attackers) documented, off by default.

## 2.5.0

Coverage and correctness audit. Detection rules: Windows 65 -> 84, Linux 14 -> 33, macOS 9 -> 22.

- **Attacker tooling (all OSes):** remote-access tools, tunnels and Tor (found in the real WannaCry
  image), cryptominers, domain discovery, credential theft (Kerberoasting, DCSync, SAM/NTDS export,
  password stores), security tools disabled, backup/database services stopped, exfiltration tools,
  persistence commands, reverse shells, lateral-movement tools (PsExec, Impacket, WinRM).
  Each record carries its own ATT&CK technique, so a finding maps only to what matched.
- **Parent/child:** web shells (web server -> shell), UAC bypass, network service -> shell.
- **New Volatility plugins:** process ghosting, Skeleton Key, direct system calls (Windows);
  afinfo/IDT/TTY hooks, keyboard notifiers, shared credentials, malfind (Linux); syscall/trap/sysctl
  hooks, malfind (macOS). Vulnerable-driver (BYOVD) list, shells owning sockets, fileless execution.
- **YARA:** one-click YARA Forge download; optional scan of all process memory
  (`--yara-scan-memory`, Settings toggle).
- **Image formats:** the format is checked before a scan; unsupported files (hiberfil.sys, E01, AFF4,
  Hyper-V state, minidumps, ELF programs) fail with the conversion command; archives can be unpacked
  from New scan; VMware metadata files are hidden from the picker; libsnappy added for AVML.
- **Correctness:** Help no longer claims hiberfil.sys support; opt-in rules (strings, YARA scan) show
  "skipped: not requested" instead of "ran, 0 evidence"; LOLBin and event-log findings map to the exact
  sub-technique; Linux secrets in environment variables.
- **Coverage report:** `attack/memory_coverage.yaml` + `tools/coverage_report.py` -> `doc/coverage.md`;
  CI fails if it is stale.
- 70 new tests (160 total), including a benign look-alike for every new detection.

## 2.4.1

- README rewritten for 2.4: every UI page and option, CLI flags, environment variables, outputs,
  native Ollama setup, how the verdict is decided, privacy and limitations. New screenshots in
  `doc/screenshots/`.
- Case page: the result tabs stay at the top of the screen while scrolling, and show counts
  (findings to act on, linked chains).
- NOTICE file with Volatility and MITRE ATT&CK attribution; `venv/` and `*.dmp` ignored by git.

## 2.4.0 — evidence-grounded investigation layer, ATT&CK provenance, timeline semantics, new UI

These changes follow three ChatGPT reviews: attack chains and Ask AI, Key Moments timeline, and ATT&CK
coverage and similarity.

**Ask AI is grounded** (`deepprobe/ai_guard.py`).
- *Root cause:* the prompt passed bare technique IDs with no names, so the model invented names like
  "T1059 Pivot". The prompt also asked "why is this more severe than any single finding", and described
  every medium link as "parent-child". Nothing checked the answer.
- The prompt now holds only:
  - the selected group's evidence model;
  - canonical ATT&CK names;
  - the list of conclusions the evidence does not support.
- The model must answer in 8 sections: observed, related, inferred, cannot conclude, alternatives,
  confidence, validation, ATT&CK.
- Every answer is checked. Sentences claiming lateral movement, credential theft or creation,
  "communicated with <IP>" (from a string in memory), "multiple entry points", "successfully …",
  or an ATT&CK ID outside the finding are removed and listed under the answer. Remaining IDs are
  rewritten with their canonical names.

**Evidence model for each linked group** (`narrative.explain`). Each group records:
- its relationship type (same process, parent-child, same file across sources, co-presence,
  cross-layer);
- primary, secondary and contextual evidence;
- what was observed and what may be inferred;
- what cannot be concluded and the alternative explanations;
- its confidence, with the reasons, and the validation steps;
- the ATT&CK techniques, taken from behavioural members only.

**Confidence is formalised** (`correlation.assess`).
- Each relationship type has a starting level.
- Identity-only members ("not in the baseline") are context, not corroboration.
- Findings from the same memory artifact are not independent.
- Co-presence never raises confidence.
- A co-presence chain with fewer than two behavioural findings is not a link and is dropped.
- Weak groups are titled "Co-present, not linked".

**ATT&CK.**
- `deepprobe/attack_ids.py` resolves canonical technique, sub-technique and tactic names, plus
  descriptions, from the local ATT&CK copy.
- Unknown or revoked IDs are dropped, and tactics are never treated as techniques.
- `deepprobe/attack_mapping.py` records provenance for every mapping: basis (observed or
  inferred), rationale, confidence, evidence IDs, tactics, and what would confirm an inferred mapping.
- Unsupported mappings were removed:
  - T1059 and TA0002 from "not in baseline";
  - T1105 and T1106 from file names;
  - T1204.002 and T1036 from Shimcache;
  - T1204 from UserAssist;
  - T1071 from plain connections;
  - TA0007 from DumpIt;
  - and others.
- The coverage chart counts unique findings (separately from evidence records), uses techniques
  only, shows tactics separately, and drills down to each finding's mapping rationale and evidence.
- Every evidence record gets an `evidence_id`, and exact duplicate records are merged.

**Malware similarity.**
- Only medium- or high-confidence mappings are compared.
- Exact and parent-only matches are reported separately.
- Generic techniques (documented for more than 20% of software) are flagged, and a ranking is only
  called discriminating when there is a distinctive exact match.
- The score is labelled "overlap score, not a probability, not attribution".
- *Root cause of "469 families":* unsupported mappings such as T1059, T1105 and T1106 matched
  roughly half of all software.

**Timeline.**
- Seven event classes. UserAssist is "historical user-interaction"; Shimcache is "historical
  compatibility-cache observation", never execution.
- Process events carry PID, PPID and path separately.
- Autostart key write times are added as "persistence configuration".
- Timestamps are normalised to UTC, keeping the raw value and its format.
- Events after acquisition are excluded (and counted); only identical records are merged.
- Each event has an event ID and source.
- The Key Moments wording now says ordering does not establish execution, causality or sequence.

**Graph.**
- Edges are styled by relationship type, with hover explanations.
- Finding nodes show the finding ID and source plugins.
- An "Open a finding" picker below the graph shows the finding and links to its raw Volatility
  output, which every finding card now also offers.

**UI revamp.**
- A top navigation bar (New scan, Cases, current case, Settings, Rules, Baseline, Help) replaces
  the sidebar.
- A status strip shows the AI model, IP reputation, code extraction, YARA rule count and ATT&CK
  version.
- Scan options are visible on the scan page.
- A Settings page holds: AI model download, Gemini key, reputation default and AbuseIPDB key,
  code-extraction limits, YARA rule upload, and an ATT&CK refresh button.
- New Cases page with filtering, and a Help page.
- The developer toolbar is hidden.

**Tests.** Added `tests/test_grounding.py` (A-G), `tests/test_timeline.py` (A-G) and
`tests/test_attack_coverage.py` (1-8), for 90 tests in total.

## 2.3.0 — reputation by default, complete reports, sharing

**Validated on the real Cridex image.** Payload extraction recovered the same valid PE (EXE, i386, identical
import hash) from explorer.exe and reader_sl.exe. Its suspicious imports include VirtualAllocEx,
WriteProcessMemory, CreateRemoteThread and HttpSendRequest, and its configuration holds 32 C2
addresses on port 8080, including all three named in the Cridex writeup.

**IP reputation is on by default.**
- Only IP addresses are sent: to the abuse.ch feeds, ipinfo.io, and AbuseIPDB when a key is given.
- Turn it off with `--offline`, `DEEPPROBE_OFFLINE=1`, or the Options checkbox.
- IPs found in the memory of flagged processes are now checked too, at most 40 per scan,
  starting with those inside the flagged region.
- New confirmed rule `memory_known_bad_indicator`: a known-bad address inside injected memory.

**Reports carry what the UI shows.** PDF and HTML now include the following sections:
- What was examined (layers)
- Key moments
- Code extracted from memory (hashes, PE details, import hash, suspicious APIs, YARA)
- Network addresses found in memory
- Known malware with similar techniques
- Indicators of compromise
- Checks that could not run

Other report changes:
- PE compile times are shown as UTC dates.
- `python -m deepprobe.rereport out/<case>` re-creates the reports of an existing case without
  re-scanning.

**Sharing.** A "Case bundle (.zip)" download holds the reports, IOCs, findings, timeline, run summary
and a README. Extracted malware is left out on purpose.

**UI**
- Icons removed.
- Findings page redesigned: numbered next-step cards and coloured tier headers. Each finding is
  labelled [CONFIRMED], [REVIEW] or [CONTEXT], and extracted code is shown as a readable details card.
- Larger result tabs.
- The coverage details open only when the result is in doubt.

## 2.2.1 — review of the rule and baseline files, readable UI

**Rule and baseline review** (checked automatically against MITRE ATT&CK 20.1):
- MITRE revoked or moved three technique IDs the rules used. T1562.001 is now T1685 (Disable or
  Modify Tools), T1070.001 is now T1685.005 and T1070.002 is now T1685.006.
- 20 rule descriptions overstated the evidence ("this is a critical", "is actively", "textbook",
  "strongly suggest"). They are rewritten to state what was linked and how strongly.
- Removed the unused `plugins` placeholder section from baseline.yaml, plus a duplicate entry.
- **Port allowlist tightened.** Connections on usual ports (53/80/443 and mail ports) are skipped
  only for programs that normally use them (`network.allowed_port_clients`: browsers, mail, svchost
  and so on). powershell.exe or an unknown program on 443 is now reported. Outbound RDP/SSH/FTP/SMTP
  to the internet is no longer allowlisted by default.

**MITRE ATT&CK map refreshes itself.** The map is updated in the background at most once a day:
- when the UI starts, and while each scan runs;
- only public MITRE data is downloaded, and nothing about the case is sent;
- the old copy stays if the download fails, and the status is shown in the MITRE tab;
- set `DEEPPROBE_NO_ATTACK_UPDATE=1` to turn it off.

**UI**
- The dark theme is now forced (`.streamlit/config.toml`). In a light-mode browser, tables, tabs,
  expanders and buttons used to be light-on-light.
- Download buttons (reports and raw artifacts) are solid green. Other buttons are light text on dark.
- **Case graph** (Attack chains tab): a new overview of the whole case.
  - Left: processes, with the process that started each one.
  - Middle: the findings, coloured by evidence tier.
  - Right: files and linked-indicator groups.
- **Timeline**: a new "Key moments" table lists only events tied to confirmed or suspicious
  findings, with why each matters and how sure the time is. A "How to read timestamps from
  memory" guide was added, and events now sort correctly.
- Evidence tables show each rule's key fields first.
- Raw artifact cards say whether a file is the CSV table, raw JSON or Volatility messages.

## 2.2.0 — forensic accuracy (Cridex benchmark review)

Every conclusion is now traceable to the artifact behind it, and every data gap is stated.

**One evidence model for process memory** (`deepprobe/memory.py`). Each executable region is
assessed once from its own attributes: private vs mapped, protection, PE header, heap
signature, share of zero bytes, and which threads start inside it. It is then reported by
exactly one rule, the strongest that applies:
- `injected_code_executing` (new, confirmed): PE image in private memory with threads running
  from it. Two independent plugins agree (malfind content + thread list). Regions in different
  processes with identical thread entry offsets are flagged as the same payload.
- `malfind_injection`: suspicious content but no thread running from it.
- `executable_memory_context` (new, context): empty allocations and heap sections that malfind
  flags on every XP system (csrss/winlogon). Listed, not hidden, and not called injection.
- `vad_exec_private`: only regions nothing else reports.

**Thread start addresses are validated.** Null, sub-64 KB and unmapped addresses go to
`thread_start_unavailable` (missing data, zero points). Duplicate Volatility rows per thread are merged.

**Kernel callbacks.** Owners are resolved against `windows.modules` + `windows.modscan` ranges.
List-walked callbacks outside every driver stay `kernel_callbacks_suspicious`. Pool-carved
structures (which can be freed memory), invalid pointers and an unavailable module list go to
`kernel_callbacks_unverified` (context). The source of each callback is recorded.

**Correlation narratives are generated from evidence** (`deepprobe/narrative.py`). Each
correlation lists what was observed, with addresses, TIDs and paths. The interpretation is
picked only from rules that fired, so IAT redirection is never mentioned without IAT evidence.
A correlation's MITRE techniques are the union of its member findings' techniques.
- When "not in the baseline" is the only corroboration, the chain is medium confidence.
- Co-presence chains say "no attack sequence is inferred".
- Titles are neutral ("Linked indicators (...)") instead of "High-Confidence Threat".

**Same-file correlation** (new): one executable path named by several independent records,
such as a Run key, Shimcache and a file object.

**Multi-layer correlation, not "system-wide compromise".** There are six independent layers:
process, process memory, kernel, network, registry/system, persistence. Each layer's status
(observed / context only / nothing found / unavailable / not assessed) is in `run_summary.json` → `layers`.
Unavailable layers become plain-language `limitations`, such as "Network analysis unavailable ... This
does not mean there was no network activity". Network enrichment no longer counts as an
assessment when no network plugin ran.

**Dependency-aware scoring** (`correlation.score_findings`):
- Findings are taken strongest first.
- A finding resting on memory regions already counted adds only the share of its regions that are new.
- Correlations add weight × confidence × 0.5 as corroboration.
- Every finding records `score_contribution` and `score_note`.

**Timeline semantics.** Every event carries Source, Semantics, EstablishesExecution
(yes/possible/no), Confidence and Timezone.
- Shimcache is split into "file modified" (not execution) and "cache updated" (possible).
- UserAssist and the memory-acquisition time are added.
- The UI hides historical metadata by default; the PDF lists it separately.

**Payload follow-up** (`deepprobe/payload.py`, Windows). For up to 3 processes with injected or
suspicious memory, DeepProbe runs `windows.memmap --pid N --dump` once and does the following:
- Cuts each flagged region out, saves it to `artifacts/payloads/` and hashes it (MD5/SHA-1/SHA-256).
- Parses PE headers (pefile) and lists suspicious API names.
- YARA-scans the region with `rules/*.yar` (yara-x or yara-python); a missing rule set is stated.
- Extracts URLs and IP:port strings from the process's user memory. Each hit is tied to its
  memory region, and hits inside the flagged region are ranked first.
- Reports the strings as `memory_network_indicators` ("not proof that a connection was made"),
  with local IOC matching kept separate.
- Records every failure on the evidence.
- Deletes the full dump afterwards unless `--keep-dumps` is given.

Options: `--no-payload-analysis`, `--payload-max-pids`.

**Process identity vs behaviour.** For identity findings, the evidence now holds two assessments:
- `IdentityAssessment`: path, parent, start time and module count, plus a note that the hash and
  signature cannot be checked from memory.
- `BehaviourAssessment`: the other findings about the same process.

**OS profile.**
- `os_label`, for example "Windows XP SP3 (5.1, build 2600) x86 PAE", is shown in every report.
- `--os` is checked against the image, and a mismatch is warned.

**Windows XP paths.** User-writable path rules now include `Application Data`, `Local Settings\Temp`
and `Documents and Settings\<user>\Desktop`. Before this, the Cridex Run key
(`...\Application Data\KB00207877.exe`) was missed. New rule: `shimcache_user_writable`.

**Technique similarity** (`deepprobe/attack_map.py`). DeepProbe now lists known malware and
tools whose MITRE ATT&CK-documented techniques overlap the observed ones:
- Uses a local ATT&CK 20.1 copy (`attack/software_techniques.json`, refresh with
  `python tools/update_attack_map.py`) plus your own `attack/custom_map.yaml`.
- Weights rare techniques more (IDF).
- Says "not discriminating" when the observed techniques are too common to narrow the family down.

**Reports and UI.**
- Every finding shows its ID, evidence tier, risk points with the reason, source plugins,
  evidence fields, alternative explanations and the next step.
- A "What this scan could not see" box and evidence-by-layer chips have been added.
- The download buttons are now prominent and placed at the top.
- Ollama answers stream with a timeout between chunks rather than for the whole answer, the
  model is preloaded, and `OLLAMA_HOST` can point at a native (GPU) Ollama on a Mac.

**Docker.** `rules/` and `attack/` are mounted, and `pyarrow` is pinned to match NumPy 1.26.

## 2.1.0 — built for SOC teams without memory-forensics training

**Verdict from the strongest evidence, in plain language.** Each finding is now
*Confirmed attack behaviour*, *Suspicious - review* or *Context only*. The verdict
(`run_summary.json` → `verdict`) follows the strongest evidence: Critical needs at least one
confirmed finding; High needs two strong indicators on the same process; Medium means
something to review; Low is background only. Many weak findings can no longer escalate a
host, and one decisive finding is never outvoted. Each verdict comes with a decision
sentence ("Escalate now: …"), the findings that drove it, and a next step for every finding.
The risk score is kept for analysts and labelled as secondary.

Validated on the two real images: WannaCry → **Critical** (ransomware chain, PIDs 816/1252),
NotchItUp → **Medium** (review malfind hits).

**New outputs:** `iocs.csv`, indicators (paths, IPs, ports, command lines, services, tasks,
registry values) with evidence tier, rule and PID, ready for a SIEM/EDR or threat-intel tool.

**Reports:** the HTML and PDF reports lead with the decision, the reasons and next steps;
findings are grouped by evidence tier; evidence is shown as compact tables.

**UI:**
- Pick the memory image from a list (with sizes); the case name fills in automatically.
- *Previous cases* on the home page reopen any earlier result in one click; `?case=<name>` in the URL opens a case directly.
- Results open with a verdict card (decision, why, next steps), evidence-tier counts, a coverage panel that only opens when coverage is poor, and downloads for PDF, HTML, IOCs and findings.
- *What to do next*: a numbered action list across all findings.
- Findings grouped by tier, each showing who it is about and its next step; *Explain with AI* on every finding.
- Capture guide ("How do I capture a memory image?"); format list updated (.dmp, .elf, .lime).
- Removed duplicated chain narratives and raw Markdown in chain boxes.

## 2.0.1 — tuned on a real image

First run on a real memory image: InCTF 2019 "NotchItUp" (Windows 7 SP1 x64, 1.6 GB),
which has a public writeup. 54/55 plugins succeeded, every rule ran, and the run took
about 3 minutes. Score went from 212 (Critical) to 48 (Medium). The image has no
malware, so Medium is the right verdict.

**Found, matching the writeup:** `Desktop\pr0t3ct3d\flag.rar` at offset `0x5fcfc4b0`
(`archive_staging`), and the archive password `RAR password = easypeasyvirus` in the
environment (new `envars_secrets` rule).

**Fixed false positives:**
- `psxview_hidden`: Volatility 2.28 emits one row per offset with string booleans; now combined per PID and cross-checked against `windows.pslist` (53 → 0).
- `iat_redirection`: **disabled**. `windows.iat` reports import-slot addresses (preferred base + slot offset), not resolved targets, so hooks cannot be seen (9,216 → 0).
- `ldr_unlinked_module`: ignores PID 4, mapped data files (`.fon`, `.mui`), WoW64 modules, and resource mappings from `C:\Windows` / `Program Files` (49 → 0).
- `registry_orphan_hives`: **disabled**. `hivescan` and `hivelist` offsets are in different address spaces.
- `kernel_callbacks_suspicious`: an unknown owner counts only at a canonical kernel address.
- `verinfo_mismatch` (pebmasquerade): only a different file name counts as spoofing, not `\Device\…` vs `C:\…` or letter case.
- `handles_dangerous_access`: parents' full access to their own children is normal.
- `token_impersonation`: SeLoadDriver/SeBackup dropped; requires `Present,Enabled` (not Default).
- Run keys: only values pointing at risky paths or script hosts; `http(s)://` removed from command-line keywords; netscan records with no remote port ignored.
- `malfind`: all-zero RWX allocations skipped. `vad_exec_private`: WoW64 processes skipped, weight 5. `sppsvc.exe` threads ignored. DumpIt weight 12 → 1.
- **Scoring:** the total score now has its own bands (`scoring.total_bands`). Using per-finding bands for the sum made any two medium findings "Critical".

**New:** `envars_secrets` and `console_command_history` (`windows.cmdscan`) rules; the "Windows version not supported" error is now classified as `unsupported`.

## 2.0.0

A correctness release. Many detections in 1.x returned nothing on real Volatility 3
output, without any error, and a few fired on clean systems. Every item below has a
regression test in `tests/`.

### Detections that silently failed

| # | Problem in 1.x | Fix |
|---|----------------|-----|
| 1 | Engines scraped Volatility's text output with regexes for `PID: … Process: …` labels that Volatility 3 never prints (malfind, iat, vadinfo, threads, ssdt, callbacks, getcellroutine, ldrmodules). | Every plugin runs with `-r json`; engines read the plugins' real column names (`deepprobe/vol.py`, `deepprobe/engines/`). |
| 2 | The handles engine's regex had `(?i)` mid-pattern, which raises on Python 3.11+ (the Docker image's version), so both handles rules and the "Credential Access + Injection" chain never fired. | Rewritten; user regexes are compiled through `safe_regex`. |
| 3 | Handle rules matched right names (`PROCESS_VM_READ`) but Volatility prints numeric masks (`0x1010`). The lsass target regex was applied to the whole line, so it never matched. | Masks are decoded bit by bit; rule names are converted to bits; target process parsed from `"lsass.exe Pid 612"`. AV/system processes ignored; query-only access no longer counts. |
| 4 | Five process patterns were written `\\.exe` in raw strings (a literal backslash), so WMI-spawn never fired and the lateral/exfil/token allowlists never applied. | Fixed; names compared with `name_matches`, which also handles the 14-character `ImageFileName` truncation. |
| 5 | Token impersonation treated every handles row as a header and skipped it. | Now uses `windows.privileges`: SeDebug/SeImpersonate/SeTcb/etc. explicitly enabled (not default) by a non-system process. |
| 6 | `windows.cmdline` names its column `Args`; two engines read `CommandLine`. `windows.pslist` has no path column, so exec-from-temp never fired. | Correct columns; image paths come from `dlllist` (falling back to the command line). |
| 7 | Hand-rolled CSV split broke on quoted commas. | CSV parsing removed (JSON). |
| 8 | stderr was merged into stdout, so Volatility warnings could become the CSV header. | stderr captured separately into `artifacts/<plugin>.stderr.txt`. |
| — | Path lists such as `\\users\\[^\\]+\\downloads\\` are regexes, but were escaped and never matched. | Treated as regexes (`compile_regex_list`). |
| — | Engines with "any of" inputs could run before all inputs finished, and the process table was memoised before `dlllist` arrived. Results depended on timing. | Engines wait for every planned input; shared tables rebuild as inputs arrive; a randomised-order test enforces it. |

### Platform and plugin correctness

| # | Fix |
|---|-----|
| 9 | OS detection tries `windows.info`, then `banners` (Linux/Darwin). Linux and macOS images were previously analysed as Windows. `--os` overrides. |
| 10 | Volatility 3 pinned to **2.28.2** (PyPI, latest as of Dec 2026; also tested on 2.27.0) in `requirements.txt` and the Dockerfile; old names map to `windows.malware.*` through `PLUGIN_ALIASES`. |
| 11 | Removed plugins that don't exist in Volatility 3 (`windows.apihooks`, `windows.clipboard`, `windows.registry.shimcache`, `mac.sessions`, `mac.volumes`) or have no detection value (`windows.statistics`, argument-less `windows.pedump`). Added `windows.etwpatch`, `windows.privileges`, `windows.malware.pebmasquerade`, `windows.malware.suspicious_threads`, `linux.malware.hidden_modules`, `linux.psaux`, `mac.psaux`. `windows.strings` runs when `--strings-file` is given. Registry Run keys are queried in both NTUSER (`Software\…`) and HKLM SOFTWARE (`Microsoft\…`) form. |
| 12 | Every plugin gets a status (`ok`, `cached`, `failed`, `timeout`, `unsupported`, `skipped`) in `artifacts/_manifest.json` and `run_summary.json`; the UI shows an **Analysis coverage** panel listing rules that could not run. |
| 13 | Engines are registered by name; a rule pointing at an unknown engine stops the run at startup. |

### False positives and scoring

| # | Fix |
|---|-----|
| 14 | Correlation weight scales with confidence: strong ×1.0, medium ×0.6, weak ×0.25 (weak co-presence used to add the full 15). Parent-child links use the whole process table. |
| 15 | Baseline expanded (~125 Windows, ~70 Linux, ~40 macOS processes). New `--learn-baseline OUT.yaml` builds a baseline from a known-clean image. |
| 16 | Per-rule `max_contribution` caps; noisy rules reweighted (`suspicious_connection` 15→4, country rule 15→4, `unknown_process_name` 5→2, known-bad port 15→8). Exited processes no longer count as hidden; JIT processes excluded from RWX checks; callbacks flag only handlers outside any module unless `flag_unlisted_modules: true`. A clean test image now scores Low. |
| 17 | Findings carry `time_utc` (process creation, connection times, task runs). New `timeline.csv` combines process, network, Shimcache, Amcache, scheduled-task and shell-history events. |

### Safety

| # | Fix |
|---|-----|
| 18 | Enrichment is offline by default: local IOC lists in `iocs/`. Online lookups need `--online-enrichment` or the UI checkbox. |
| 19 | AI prompts wrap evidence in `<evidence>` delimiters and tell the model never to follow instructions inside it. The Gemini key moved from the URL to a header. |
| 20 | Streamlit XSRF protection re-enabled; the container runs as a non-root user. |
| 21 | `datetime.UTC` (3.11-only) replaced with `timezone.utc`; `now_iso()` no longer produces `+00:00Z`; the PDF footer's "UTC" time is now actually UTC. |

### Engineering

| # | Fix |
|---|-----|
| 22 | `tests/`: engine unit tests, end-to-end runs against a fake `vol`, a Volatility contract test (plugin names and column names), and GitHub Actions CI on Python 3.10–3.12. |
| 23 | Plugins run in parallel (`--jobs`, default 3) with per-plugin timeouts and a fingerprinted result cache. Fast, high-value plugins run first, and engines start as soon as their inputs are ready, so findings stream into the UI during the run. |
| 24 | `runner.py` (3,200 lines) split into the `deepprobe/` package; `[DEBUG]` noise removed. |

### Rules changed or disabled

- `entropy_anomaly` — **disabled**. `vadinfo` does not return region contents, so the old engine could never compute entropy. Re-enable once region dumping is added.
- `statistics_profile_anomaly` — **disabled**. `windows.statistics` only reports page counts.
- `sessions_anomalous` — **disabled by default**. Volatility 3's sessions plugin has no authentication-package column. The engine now flags shells by session owner instead.
- `verinfo_mismatch` — now detects system-binary names running from non-system paths, plus PEB spoofing (`pebmasquerade`). Volatility's verinfo has no path to compare.
- `token_impersonation` — now based on explicitly enabled sensitive privileges (see #5).
- `kernel_callbacks_suspicious` — flags only handlers outside any loaded module, by default.

### Other

- HTML report: Markdown asterisks and backticks are now real `<b>`/`<code>`; evidence rendering can no longer crash the report; quotes are escaped.
- Removed the `ipaddress` PyPI backport (it shadows the standard library) and unused `httpx`.
- The "external IP" test now means "outside RFC1918, loopback, link-local, CGNAT and multicast space", rather than Python's `is_private`, which also hides documentation ranges.
