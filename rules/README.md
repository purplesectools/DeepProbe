# YARA rules for payload analysis

Put `.yar` / `.yara` files here. After each scan, DeepProbe cuts every injected or suspicious
memory region out of the process dump and scans it with these rules (yara-x or yara-python,
whichever is installed). Results appear on the region's evidence as `YARA`.

With no rules here the evidence says so (`no YARA rules in rules/`); it never reports
"no match" for a scan that did not happen.

Good free sources: https://github.com/Neo23x0/signature-base (yara/), https://github.com/elastic/protections-artifacts (yara/rules).
Check each rule set's licence before use.
