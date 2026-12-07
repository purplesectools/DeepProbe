# Local IOC lists (offline enrichment)

Put IP blocklists here as `.txt` or `.csv` files: one IP per line, or the IP in the
first column. Lines starting with `#` are ignored.

DeepProbe checks every external IP in the memory image against these files without
sending anything off the machine. Matches are reported by the
`suspicious_network_malicious_ip` rule.

Online lookups (abuse.ch feeds, AbuseIPDB, ipinfo.io) happen only when you tick
"Allow online IP reputation lookups" in the UI or pass `--online-enrichment`.
