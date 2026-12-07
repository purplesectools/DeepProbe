# Cridex benchmark (exp1.vmem) — review, root causes and changes in 2.2.0

Image: Windows XP SP3 x86 PAE (5.1, build 2600), captured 2012-07-22 02:45:08 UTC.
Volatility 3.2.28.2.

The "after" results below come from replaying the real plugin output of the first run through
2.2.0 with `--no-payload-analysis`. Payload extraction needs a new `windows.memmap --dump` run on
the image; its results appear after the next scan.

## Before and after

| | 2.1.0 (first run) | 2.2.0 |
|---|---|---|
| Verdict | Critical | Critical |
| Driven by | "High-Confidence Threat (Evasive Execution and Hiding)" (text claimed IAT redirection), malfind, kernel callback | Program image injected into memory and running: explorer.exe 1484 @0x1460000 and reader_sl.exe 1640 @0x3d0000; same payload (thread entry offsets 0x5ad0, 0x8680, 0x8e30 identical in both) |
| malfind | 4 processes incl. csrss/winlogon, reported as injection | explorer + reader_sl confirmed; 12 csrss/winlogon regions shown as context (9 empty RWX allocations, 3 heap sections) |
| Threads | smss/csrss with start 0x0 counted as shellcode | 5 threads with null/sub-64 KB addresses reported as unavailable data (0 points); 8 real threads listed on the injected regions |
| Kernel callback 0xf41b53e8 | "outside any loaded module" (10 pts) | GenericKernelCallback carved by pool scan, owner not in 109 module ranges: unknown ownership (context, 3 pts); 0x1375c085 flagged as invalid pointer |
| System-wide compromise | Claimed (kernel + process) | Not claimed: only the process-memory layer has suspicious-tier evidence; kernel evidence is context |
| Network | Silent | "Network analysis unavailable: windows.netscan does not support Windows XP. This does not mean there was no network activity." |
| Persistence | Missed | Run key `HKCU\...\Run\KB00207877.exe` → `C:\Documents and Settings\Robert\Application Data\KB00207877.exe` |
| Same file across records | — | KB00207877.exe in Run key + Shimcache + file objects |
| Timeline | 2008 Shimcache times shown as execution | Shimcache split into "file modified" (not execution) and "cache updated" (possible); UserAssist and acquisition time added |
| Risk score | 67 (several counts of the same two regions) | 49, dependency-aware (injected regions counted once) |
| OS shown | "windows" | Windows XP SP3 (5.1, build 2600) x86 PAE |

Fewer alerts was not the goal, and the finding count did not simply drop. New evidence
appeared (the Run key, the Shimcache entry, the same-file link and the shared payload), and
weak evidence was relabelled rather than removed.

## Root causes, by review item

1. **malfind false positives.** The engine skipped only regions whose hexdump was 100 % zeros. The
   winlogon regions are about 95 % zeros, so they passed. Mapped heap sections (heap signature
   `ff ee ff ee` at offset 8) were not recognised at all. There was also no private/mapped,
   PE-header or thread check. *Fix:* the `deepprobe/memory.py` region model and new rules
   `injected_code_executing` and `executable_memory_context`.
2. **Thread address 0x0.** suspicious_threads rows were passed straight through, and each thread
   appeared twice (one row per note). *Fix:* addresses are classified (null, sub-64 KB, unmapped,
   in module, private executable, executable unbacked), the duplicate rows are merged, and a new
   `thread_start_unavailable` rule holds the unavailable ones.
3. **Kernel callback.** Any callback with no module name at a kernel address was flagged. The
   engine did not resolve owners, did not tell pool-carved structures from list-walked ones, and
   (on x64) did not treat 48-bit pointers as kernel addresses. *Fix:* `classify_callbacks` plus a
   new `kernel_callbacks_unverified` rule.
4. **Unsupported narrative.** The rule's static YAML text mentioned IAT redirection whenever the
   rule fired. The rule's static MITRE list was also used. Same-PID links to "not in baseline"
   counted as strong. *Fix:* `deepprobe/narrative.py` generates Observed / Interpretation /
   Confidence from the member findings. MITRE techniques come only from member findings.
   Baseline-only corroboration is now medium confidence, and titles are neutral.
5. **System-wide compromise.** Any two layers with weight ≥ 7 counted, including the
   kernel-callback false positive. There was no record of which layers were assessed or
   unavailable. *Fix:* six independent layers are defined, context findings do not count, and
   `layers` and `limitations` are recorded in `run_summary.json`.
6. **Timeline.** Every source went into one list with a single timestamp column. *Fix:* each
   event records Source, Semantics, EstablishesExecution, Confidence and Timezone.
7. **Network.** Volatility 3 has no TCP/IP plugin for Windows XP (`NotImplementedError: This
   version of Windows is not supported: 5.1`). The plugin was correctly marked unsupported, but
   the network enrichment rules still reported "ran" (on zero connections), so the network layer
   looked assessed. *Fix:* enrichment is now skipped with a reason when no network plugin
   succeeded. Network strings from suspicious processes come from the new payload follow-up,
   reported as strings and not as connections.
8. **Payload analysis.** There was none. *Fix:* `deepprobe/payload.py` dumps each suspicious
   process once with memmap, then cuts out and hashes the flagged regions, parses PE headers,
   scans with YARA (`rules/`) and extracts URLs/IP:port values, each tied to its memory region.
   Every failure is recorded on the evidence.
9. **Score double counting.** The score was a plain sum. *Fix:* `score_findings`, which is
   dependency-aware (see README → "How the risk score is calculated").
10. **Process identity.** Baseline absence was the only signal. *Fix:* `deepprobe/identity.py`
    adds IdentityAssessment (path, parent, start time, modules, plus a note that the hash and
    signature are not checkable from memory) and BehaviourAssessment (other findings about the
    same PID) as separate fields.
11. **OS profile.** The report printed the profile key ("windows"). *Fix:* `os_label` is built
    from windows.info, and a forced `--os` is checked against the image. No evidence of
    "Windows 8.1" was found in the run's data; windows.info reports NtMajor 5 / NtMinor 1 / SP3.
12. **Reporting.** Every finding now shows its ID, evidence tier, risk points with the reason,
    source plugins, key evidence fields, alternative explanations and the next step. A "what this
    scan could not see" box was added.
13. **Missed persistence (found during verification).** User-writable path rules only knew
    Vista+ paths (`\AppData\`), so the XP Run key and Shimcache entries under `Application Data`
    were missed. *Fix:* XP paths were added to every path rule, plus a new `shimcache_user_writable` rule.

## Tests

`tests/test_forensic_accuracy.py` covers A–J and payload extraction. It has 17 tests: two for
A, one each for B and C, two for D, two for E, one for F, one for G, two for H, one for I, two
for J, and two for payload extraction and its failure. Existing tests were updated where
behaviour intentionally changed. The full suite is 62 tests, and all pass on Volatility 2.28.2.

Replay of the earlier real runs found no verdict regressions:
- WannaCry: Critical (ransomware confirmed).
- NotchItUp: Medium.

## Remaining limitations

- **Windows XP:** there is no network plugin in Volatility 3. cmdscan/consoles, scheduled tasks
  and Amcache are unavailable or empty, so command history and network connections cannot be
  recovered by DeepProbe on XP. Use Volatility 2 `connscan`/`sockets` if they are needed.
- **Payload strings** show what is in memory, not what was sent. Matches against `iocs/` lists
  are enrichment, not proof.
- **YARA** runs only with rules you place in `rules/`; none ship with DeepProbe.
- **Signatures and file hashes** of on-disk executables cannot be checked from memory.
- **Technique similarity** is not discriminating for common techniques. For this image,
  358 families share at least two of the observed techniques.
