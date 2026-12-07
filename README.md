# DeepProbe

### Memory forensics for SOC teams: from a raw memory image to a verdict you can act on

DeepProbe runs [Volatility 3](https://github.com/volatilityfoundation/volatility3) for you, checks the
results against 88 detection rules, links related findings, extracts injected code, and explains
everything in plain language. Each conclusion points back to the plugin rows it came from.

It is built for SOC and IR analysts who are not memory-forensics specialists. It works just as well
as a fast first pass for experienced DFIR people.

![Case verdict](./doc/screenshots/verdict.png)

**Contents:** [What you get](#what-you-get) · [Quick start](#quick-start) · [The UI, page by page](#the-ui-page-by-page) ·
[Every option](#every-option) · [Outputs](#outputs) · [How DeepProbe decides](#how-deepprobe-decides) ·
[Configuration](#configuration) · [Limitations](#limitations) · [Development](#development) · [License](#license)

---

## What you get

| | |
|---|---|
| **A verdict with a next step** | Critical / High / Medium / Low / Inconclusive, the reasons for it, and what to do now |
| **Three evidence tiers** | Every finding is *Confirmed attack behaviour*, *Suspicious - review* or *Context only* |
| **"What this scan could not see"** | Coverage per layer, so "no finding" never hides "never ran" |
| **Injected code, extracted** | Injected regions are cut out of process memory, hashed (SHA-256, imphash), PE-parsed and YARA-scanned |
| **Network indicators in memory** | IPs and URLs found inside a suspicious region, with online reputation (on by default) |
| **Linked findings** | Findings joined by process, parent-child, shared file or shared payload, with a case graph and an evidence model |
| **Timeline with meaning** | Key moments, with what each timestamp actually means (execution, file time, capture), up to the moment of capture |
| **MITRE ATT&CK with provenance** | Each technique shows why it was mapped. Known malware with similar techniques, weighted so common techniques count less |
| **Grounded AI explanations** | A local LLM (Ollama) explains a finding using only its evidence. Unsupported sentences are removed |
| **Reports and sharing** | PDF, HTML, IOCs (CSV), findings (JSONL), and a case bundle (.zip) holding everything the UI shows |

Validated on real images, including Cridex (exp1). DeepProbe found the injected PE in `explorer.exe` and
`reader_sl.exe` (same imphash), the C2 addresses in their memory, and the Run key. See
[doc/benchmark-cridex.md](./doc/benchmark-cridex.md).

---

## Quick start

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (macOS/Windows) or Docker Engine
(Linux), with at least 8 GB of RAM available to Docker.

```bash
git clone https://github.com/purplesectools/DeepProbe.git
cd DeepProbe
mkdir -p memory out
cp /path/to/image.vmem memory/          # raw, .mem, .vmem, .dmp, .lime, crash dumps
docker compose up --build
```

Open **http://localhost:8501**, pick the image, give the case a name and click **Analyse memory image**.

Compose starts three services:
- `ollama`, the local AI;
- `ollama-pull`, which downloads the default model once;
- `deepprobe`, the UI and analysis engine.

Windows symbol tables are cached in a Docker volume, so only the first scan of a new kernel build
downloads them.

### Faster AI: run Ollama on the computer itself

Ollama inside Docker never uses the GPU on a Mac, so explanations there can take minutes. For speed,
use the Ollama installed on the computer:

| Computer | Best setup |
|---|---|
| **Mac (Apple Silicon or Intel)** | Ollama installed on the Mac (uses the Apple GPU), steps below |
| **Windows with NVIDIA GPU** | Ollama for Windows (steps below), or the bundled Ollama with the GPU block in `docker-compose.yml` uncommented (Docker Desktop with WSL2) |
| **Linux with NVIDIA GPU** | The bundled Ollama with the GPU block uncommented (needs the NVIDIA Container Toolkit) |
| **No GPU** | The bundled Ollama with a small model (`llama3.2:3b`, `phi3:mini`) |

**Steps (Mac shown; Windows is the same with the Windows installer):**

1. Install Ollama. Use either the app from https://ollama.com/download or `brew install ollama`.
2. Start it:
   - **App:** the llama icon in the menu bar means it is running.
   - **Homebrew:** run this in its own terminal and leave it open:
     ```bash
     OLLAMA_HOST=0.0.0.0 ollama serve
     ```
     `0.0.0.0` lets the DeepProbe container reach it. Keep the macOS firewall on so it is not
     reachable from other machines.
3. Check that it answers: `curl http://localhost:11434` should print `Ollama is running`.
4. Download a model once: `ollama pull llama3.2:3b` (or `llama3.1:8b` with 16 GB RAM or more).
5. Create a file named `.env` next to `docker-compose.yml` containing:
   ```
   OLLAMA_HOST=http://host.docker.internal:11434
   ```
6. Start only DeepProbe: `docker compose up --build --no-deps deepprobe`.
7. The status strip at the top of the UI should read **AI: <model> ready**.

Without Docker (`streamlit run app.py`), DeepProbe finds an Ollama on the same computer at
`http://localhost:11434` automatically.

### Other ways to run

**Docker without Compose** (you already run Ollama yourself):

```bash
docker build -t deepprobe .
docker run --rm -p 127.0.0.1:8501:8501 \
  -e OLLAMA_HOST=http://host.docker.internal:11434 --add-host host.docker.internal:host-gateway \
  -v "$(pwd)/memory:/app/memory" -v "$(pwd)/out:/app/out" -v "$(pwd)/rules:/app/rules" \
  deepprobe
```

Binding to `127.0.0.1` keeps the UI on your machine only.

**Local Python** (3.10–3.12):

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt            # volatility3==2.28.2 is pinned
streamlit run app.py                       # UI
python runner.py --image memory/host.vmem --case host1 --outdir out/host1   # or the CLI only
```

---

## The UI, page by page

The navigation bar at the top is always visible: **New scan · Cases · Case · Settings · Rules · Baseline · Help**.
Below it, the **status strip** shows the current state of everything that affects a scan:
- AI: model ready, not downloaded, or Ollama not reachable;
- IP reputation: online or offline;
- Code extraction: on or off;
- YARA rules: how many are loaded;
- ATT&CK data: version and freshness.

Click **change in Settings** to adjust any of them.

### New scan

![New scan](./doc/screenshots/new-scan.png)

| Field / option | What it does |
|---|---|
| **Memory image** | Pick an image from `memory/`, or type its file name |
| **Case name** | Results go to `out/<case name>/` |
| **Check IP reputation online** | Looks up IP addresses found in memory (on by default; see [Privacy](#privacy)) |
| **Extract injected code** | Dumps suspicious processes once and analyses the injected regions (on by default) |
| **Re-analyse existing case** | Runs again into an existing case. Volatility results are cached, so this is fast |
| **Analyse memory image** | Starts the scan. Progress shows each plugin and rule as it finishes |
| **Recent cases** | Open a previous case in one click |

### Case (the results)

The case page opens with what a SOC analyst needs first:

1. **Verdict banner.** Level, action ("Escalate now…"), and the findings that set it, each with a next step.
2. **What this scan could not see.** Plugins that failed or were unsupported, and what that means.
3. **Evidence by layer.** Process, Process memory, Kernel, Network, Registry/system artifacts, Persistence.
   Each layer is marked: suspicious activity observed, context only, nothing found, or unavailable.
4. **Download the report.** PDF, HTML, IOCs (CSV), Findings (JSONL), Case bundle (.zip).
5. **Counters.** Confirmed, Suspicious, Context only, Linked chains, Risk score.

Then come the tabs:

| Tab | What is in it |
|---|---|
| **Findings and next steps** | "What to do next" as a numbered list, then the findings grouped by tier. Each finding has its evidence table, the extracted code card, **Ask AI**, and links to the raw plugin rows |
| **Attack chains** | Case graph plus linked groups. Each group has an evidence model: relationship, primary/secondary/context evidence, observed, inferred, what it *cannot* conclude, alternative explanations, confidence rationale, validation steps |
| **Timeline** | Key moments, then the full timeline grouped by event class |
| **MITRE ATT&CK** | Observed techniques with tactic, why each was mapped, and the findings behind it. Then known malware with similar techniques |
| **Raw artifacts** | Every Volatility plugin's output as a table, with status, run time, and CSV/JSON download |

![What to do next](./doc/screenshots/next-steps.png)

**Extracted code card.** For each injected region, the card shows:
- the saved file;
- SHA-256, MD5 and imphash;
- whether it is a valid PE, plus its architecture and compile time;
- suspicious imported APIs;
- YARA matches;
- network indicators found in the region, with their reputation.

![Extracted code](./doc/screenshots/extracted-code.png)

**Case graph and linked groups.** Nodes are processes, files and findings. Edges are typed by
relationship (same process, parent-child, same file, same payload, co-present). Hover over an edge to
see why it exists, or click **Open a finding** to jump to it.

![Case graph](./doc/screenshots/case-graph.png)
![Linked group evidence model](./doc/screenshots/linked-group.png)

**Timeline.** Each event carries:
- its class (process start, network, execution evidence, file time, registry write, service, capture);
- what the timestamp means. For example, a Shimcache time is the file's last-modified time, not a run time;
- how reliable it is.

Events after the moment of capture are excluded and counted. All times are UTC.

![Timeline](./doc/screenshots/timeline.png)

**MITRE ATT&CK.** Each technique row says:
- how it was mapped: by the rule, or by observed behaviour;
- which findings support it.

Similar-malware matching counts exact technique matches above parent-technique matches. It weights
rare techniques above common ones, and flags whether a match is *discriminating* or only generic.

![MITRE ATT&CK](./doc/screenshots/attack.png)

**Ask AI.** Explains one finding or one linked group. The prompt contains only that item's evidence,
canonical ATT&CK names, and a list of forbidden claims. Any sentence the model cannot support from the
evidence is removed before you see it, and ATT&CK IDs are normalised. The answer keeps a fixed
structure: what was seen, what it suggests, what it does not prove, other explanations, next checks.

### Cases

Lists every case in `out/` with verdict, image, OS, finding counts and analysis time, with a filter box.
**Open** loads the case. Download the bundle from the case page; re-create reports with
`python -m deepprobe.rereport`.

### Settings

![Settings](./doc/screenshots/settings.png)

| Section | Options |
|---|---|
| **AI** | Ollama status and address; model to use (installed models listed, with a **Download** button for recommended ones); optional Gemini API key for cloud AI |
| **IP reputation** | Online by default (on/off); optional AbuseIPDB API key |
| **Code extraction and YARA** | Extraction on/off; how many processes to dump (1–10, default 3); YARA rules loaded from `rules/`; upload `.yar` / `.yara` files |
| **MITRE ATT&CK data** | Version and last refresh; **Refresh ATT&CK data now** |

Settings apply to new scans in this browser session. Set defaults for every session with the
[environment variables](#environment-variables).

### Rules and Baseline

See every detection rule per OS (engine, weight, ATT&CK) and everything the baseline excludes.
Edit `detections.yaml` and `baseline.yaml` themselves to change them; changes apply to the next scan.

### Help

Covers how to capture a memory image, the supported formats, how to read the results, and how to share a case.

---

## Every option

### Command line

`python runner.py --image <path> [options]` runs the same analysis without the UI. Inside Docker, run
it with `docker compose exec deepprobe python runner.py …`.

| Option | Default | Purpose |
|---|---|---|
| `--image PATH` | required | Memory image |
| `--case NAME` | image name | Case name |
| `--outdir DIR` | `out/<case>` | Output folder |
| `--os windows\|linux\|macos` | auto | Skip OS detection. DeepProbe warns if the image looks like a different OS |
| `--jobs N` | 3 | Plugins run in parallel (each `vol` process needs about 1–2 GB RAM) |
| `--timeout S` | 900 | Per-plugin timeout in seconds |
| `--no-cache` | off | Re-run plugins even if cached results exist |
| `--offline` | off | No online lookups; local IOC lists only |
| `--api-key KEY` | none | AbuseIPDB key for IP reputation |
| `--ioc-file PATH` | `iocs/` | Local IP blocklist file or folder (repeatable) |
| `--strings-file PATH` | none | `strings` output for `windows.strings` IOC matching |
| `--no-payload-analysis` | off | Do not dump and analyse suspicious processes |
| `--payload-max-pids N` | 3 | Processes to dump for payload analysis |
| `--keep-dumps` | off | Keep full process dumps (otherwise only the extracted regions are kept) |
| `--vol-arg=ARG` | none | Pass an argument to `vol`, for example `--vol-arg=-s --vol-arg=/symbols` |
| `--detections FILE` | `detections.yaml` | Use another rule file |
| `--baseline FILE` | `baseline.yaml` | Use another baseline |
| `--learn-baseline OUT.yaml` | none | Treat the image as clean and write a baseline that suppresses what fired |
| `--online-enrichment` | n/a | Kept for compatibility. Online lookups are already the default |

### Other commands

| Command | Purpose |
|---|---|
| `python -m deepprobe.rereport out/<case>` | Re-create `report.pdf` and `report.html` from an existing case without re-scanning |
| `python tools/update_attack_map.py` | Refresh `attack/software_techniques.json` from MITRE ATT&CK now |

### Environment variables

Set these in `.env` (Compose) or your shell.

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_HOST` | Compose: `http://ollama:11434`; local: `http://localhost:11434` | Where Ollama is |
| `DEFAULT_MODEL` | `llama3.2:3b` | Model selected at start |
| `OLLAMA_READ_TIMEOUT` | 600 | Seconds to wait for the model's next token |
| `OLLAMA_NUM_PREDICT` | 400 | Maximum length of an AI answer (tokens) |
| `OLLAMA_NUM_CTX` | 4096 | Context window sent to Ollama |
| `OLLAMA_KEEP_ALIVE_REQ` | 30m | How long Ollama keeps the model loaded |
| `DEEPPROBE_OFFLINE` | unset | `1` turns online IP reputation off by default |
| `DEEPPROBE_NO_ATTACK_UPDATE` | unset | `1` stops the daily background ATT&CK refresh (air-gapped sites) |
| `DEEPPROBE_JOBS` | 3 | Parallel plugins for scans started from the UI |
| `DEEPPROBE_RUN_TIMEOUT` | 7200 | Maximum seconds for a whole scan started from the UI |

### Air-gapped use

1. Set `DEEPPROBE_OFFLINE=1` and `DEEPPROBE_NO_ATTACK_UPDATE=1`.
2. Put IP blocklists in `iocs/`.
3. Pre-populate the Volatility symbol cache, or mount a symbols folder and pass
   `--vol-arg=-s --vol-arg=/symbols`.

The shipped ATT&CK data (`attack/software_techniques.json`) works offline.

---

## Outputs

Everything is written to `out/<case>/`:

| File | Contents |
|---|---|
| `report.pdf`, `report.html` | Everything the UI shows: verdict, limitations, layers, next steps, findings with evidence and mapping basis, extracted code, linked groups with their evidence model, timeline, ATT&CK coverage and similar malware |
| `iocs.csv` | Indicators (hashes, IPs in memory, URLs, paths, command lines, autostart entries, services) with tier, rule and PID, for your SIEM/EDR |
| `findings.jsonl` | One finding per line, with evidence IDs, tier, ATT&CK mappings and timestamps |
| `correlated_findings.json` | Linked groups only |
| `run_summary.json` | Verdict, score, OS, versions, layer coverage, limitations, and the status of every plugin and rule |
| `timeline.csv` | Normalised timeline with class, semantics and reliability |
| `artifacts/<plugin>.json/.csv` | Raw plugin output; `_manifest.json` holds status, timing and cache data |
| `artifacts/payloads/` | Extracted injected regions (`pid<PID>_<address>.bin`) |

**Case bundle (.zip).** Download it from the case page. It holds the reports, IOCs, findings, timeline
and summary, and is the easiest way to hand a case to someone else.

Extracted payloads are **live malware** and are deliberately left out of the bundle. Share them only
through your malware-handling process, for example a password-protected archive.

---

## How DeepProbe decides

### Verdict

| Verdict | Meaning | What to do |
|---|---|---|
| **Critical** | At least one *confirmed* attack behaviour: injected code that is running, a known-bad indicator in injected memory, ransomware, credential dumping, or a strong same-process chain | Escalate now; isolate the host |
| **High** | Two strong indicators on the same process | Investigate today |
| **Medium** | Suspicious activity that may be legitimate | Have an analyst review |
| **Low** | Background observations only | No action needed |
| **Inconclusive** | Most checks could not run | Fix coverage (usually symbols) and re-run |

The numeric risk score is kept for analysts and trend tracking. It does not set the verdict.

### Evidence model

- **One memory region = one piece of evidence.** Each executable region is assessed once and reported
  by the strongest rule that applies, with every attribute shown. Attributes include private or
  mapped, protection, PE header, and threads starting inside.
- **Execution needs two sources.** "Injected code executing" is confirmed only when malfind sees the
  code and the thread list shows threads starting inside it.
- **Thread start addresses are validated.** Null or impossible addresses are reported as missing data,
  never as code execution.
- **Kernel callbacks.** Owners are resolved against loaded and carved driver ranges. Unknown owners are
  "unverified", not "rootkit".
- **Payload follow-up.** Injected regions are cut from a single `windows.memmap --dump` per process,
  then hashed, PE-parsed and YARA-scanned. Indicators found inside them are looked up.

### Linked findings

Findings are linked by:
- the same process;
- a parent-child relationship;
- the same file in several independent records;
- the same payload in several processes;
- system-wide patterns.

Each link has a confidence and a written rationale. Identity-only signals (an odd name or path) do not
raise confidence the way behaviour does. Findings that merely occur at the same time are shown as
"co-present, not linked".

### Scoring

Each rule has a weight. Linked evidence is counted once: a region reported by several rules adds its
weight once. Links add a fraction of the weight of what they join. Score bands are set in `detections.yaml`.

---

## Configuration

| File / folder | Purpose |
|---|---|
| `detections.yaml` | Rules per OS: `id`, `title`, `narrative`, `engine`, `weight`, `max_contribution`, `mitre`, `enabled`, `params`. Unknown engines stop the run with an error |
| `baseline.yaml` | Expected state of your estate: trusted processes and paths, allowed ports (`allow_ports`) and the clients allowed to use them (`allowed_port_clients`), known network ranges |
| `rules/` | YARA rules (`.yar`, `.yara`) used to scan extracted code. See [rules/README.md](./rules/README.md) for sources |
| `iocs/` | Local IP blocklists for offline enrichment |
| `attack/software_techniques.json` | Malware-to-technique data from MITRE ATT&CK, refreshed in the background once a day |
| `attack/custom_map.yaml` | Your own malware families and techniques, merged with the MITRE data |
| `.streamlit/config.toml` | UI theme |

**Build a baseline for your estate** from a known-clean ("golden") image:

```bash
python runner.py --image memory/gold.raw --case gold --learn-baseline baseline.learned.yaml
```

Review the learned file, then merge it into `baseline.yaml`. Findings a baseline must never suppress
(injection, rootkit hooks) are listed at the top for review.

**AI models:**

| Model | Size | Notes |
|---|---|---|
| `llama3.2:3b` | ~2 GB | Default; fast on any machine |
| `llama3.1:8b` | ~5 GB | Better explanations; 16 GB RAM recommended |
| `mistral:7b` | ~4 GB | Good instruction following |
| `phi3:mini` | ~2.3 GB | Light |
| `gemma2:2b` | ~1.6 GB | Very light |

### Privacy

- **Memory images and findings stay on your machine.** The AI runs locally through Ollama unless you
  add a Gemini key.
- **Online IP reputation sends only IP addresses**, to abuse.ch feeds and ipinfo.io, and to AbuseIPDB
  if you add a key. At most 40 lookups per scan. Turn it off with `--offline`, `DEEPPROBE_OFFLINE=1`
  or the Settings toggle.
- **The ATT&CK refresh** downloads public data from MITRE's GitHub.

---

## Limitations

- Windows has the deepest coverage (65 rules). Linux (14) and macOS (9) coverage is basic.
- Results depend on Volatility. If a plugin fails or the symbols are missing, the case page says so
  under "What this scan could not see".
- Shimcache and Amcache times are file times, not run times. The timeline labels them that way.
- Similar-malware matching is a lead, not attribution.
- AI explanations are an aid for reading the evidence. The evidence and the verdict come from the
  rules, not from the model.

---

## Project structure

```text
DeepProbe/
├── app.py                  # Streamlit UI and AI integration
├── runner.py               # CLI entry point
├── deepprobe/
│   ├── cli.py              # plan → run → detect → payload follow-up → correlate → report
│   ├── vol.py              # Volatility runner: JSON output, parallelism, timeouts, cache
│   ├── osdetect.py         # OS and build detection
│   ├── engines/            # detection engines (Windows, network, Linux/macOS)
│   ├── memory.py           # memory-region evidence model and thread classification
│   ├── payload.py          # process dump, region extraction, hashing, PE, YARA, indicators
│   ├── correlation.py      # linked groups, confidence, layer coverage, scoring
│   ├── narrative.py        # structured evidence model for each linked group
│   ├── verdict.py          # tiers, verdict, next steps
│   ├── timeline.py         # normalised timeline and key moments
│   ├── attack_*.py         # ATT&CK names, mapping provenance, similar-malware matching, refresh
│   ├── ai_guard.py         # grounded prompts and checks on AI answers
│   ├── enrichment.py       # local IOC lists and online reputation
│   ├── report*.py          # PDF and HTML reports
│   ├── rereport.py         # re-create the reports of an existing case
│   └── baseline_learn.py   # --learn-baseline
├── detections.yaml · baseline.yaml
├── rules/ · iocs/ · attack/ · tools/
├── tests/                  # pytest suite with a fake `vol` serving real Volatility JSON shapes
├── doc/                    # benchmark and screenshots
├── Dockerfile · docker-compose.yml
├── memory/                 # put images here (not committed)
└── out/                    # results (not committed)
```

## Development

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The suite runs the full pipeline against a fake `vol` that prints JSON in the shape Volatility 3 prints.
It covers forensic accuracy, AI grounding, timeline semantics and ATT&CK coverage.
`tests/test_volatility_contract.py` checks that every plugin in `detections.yaml` exists in the installed
Volatility and that the fixtures use the plugins' real column names. If Volatility changes, CI fails
instead of the detections going quiet. CI runs on Python 3.10–3.12.

See [CHANGELOG.md](./CHANGELOG.md) for what changed in each release.

## Contributing

Bug reports, detection rules, YARA rule suggestions, test images and UI improvements are welcome. Open an
issue or a pull request.

When you add a rule, include a fixture and a test showing that it fires and that it stays quiet on
clean data. Never commit memory images or extracted payloads.

---

## License

DeepProbe is a wrapper built on the [Volatility 3 Framework](https://github.com/volatilityfoundation/volatility3)
and is distributed under the **Volatility Software License (VSL), Version 1.0**. This copyleft license
requires that additions and wrappers built on the Volatility Framework be made publicly available
under the same terms. The full text is in [`LICENSE`](./LICENSE).

## Attribution

- DeepProbe is an independent community project built on Volatility 3, which is developed by the
  [Volatility Foundation](https://github.com/volatilityfoundation/volatility3). It is not affiliated
  with or endorsed by the Volatility Foundation.
- MITRE ATT&CK® data is © The MITRE Corporation, used under the
  [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
  ATT&CK® is a registered trademark of The MITRE Corporation. See [NOTICE](./NOTICE).
