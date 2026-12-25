# YARA rules for payload analysis

Put `.yar` / `.yara` files here. After each scan, DeepProbe cuts every injected or suspicious
memory region out of the process dump and scans it with these rules (yara-x or yara-python,
whichever is installed). Results appear on the region's evidence as `YARA`.

With no rules here the evidence says so (`no YARA rules in rules/`); it never reports
"no match" for a scan that did not happen.

**Quickest start:** Settings → *Download YARA Forge core rules*, or

    python tools/fetch_yara_rules.py core      # ~5,000 curated rules -> rules/yara-forge-core.yar

[YARA Forge](https://github.com/YARAHQ/yara-forge) collects and quality-checks rules from many public
repositories every week; each rule keeps its author, licence and reference in its metadata. Once downloaded, the package is re-fetched automatically when it is older than 7 days, at the start of
a scan (not in offline mode; turn off with `DEEPPROBE_NO_YARA_UPDATE=1`). `extended`
and `full` packages have more rules and more false positives.

**All process memory:** turn on *YARA scan all process memory* in Settings (or `--yara-scan-memory`).
DeepProbe compiles every file here into one rule set and runs `windows.vadyarascan` /
`linux.vmayarascan`; each (process, rule) hit becomes evidence of the `yara_memory_match` finding.
This adds minutes on large images.

Other free sources: https://github.com/Neo23x0/signature-base (yara/),
https://github.com/elastic/protections-artifacts (yara/rules). Check each rule set's licence before use.
