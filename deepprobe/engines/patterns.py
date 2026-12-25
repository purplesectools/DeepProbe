"""
Behaviour patterns visible in a process table: what is running, with which
command line, under which parent.  One engine, several packs; each rule in
detections.yaml picks a pack with ``params.pack``, so every pack has its own
rule id, ATT&CK mapping, weight and next step.

Every pattern here matches attacker *tooling or commands*, not a file on disk:
it shows the tool was running (or its command line was still in memory) when
the image was taken.  Command lines of exited processes can remain in memory,
which the evidence says.

Extra patterns can be added per rule with ``params.extra``:
    extra: [{label: "my tool", regex: "(?i)mytool\\.exe"}]
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence, Tuple

from ..util import basename, s, safe_regex, unique
from . import Ctx, engine
from .common import PROC_REQ, processes

Pat = Tuple[str, "re.Pattern[str]"]


def _p(label: str, rx: str) -> Pat:
    return label, re.compile(rx, re.I)


# Matched against "<image name> <command line>" unless noted.
PACKS: Dict[str, List[Pat]] = {
    # T1219 Remote Access Tools - favourite of ransomware affiliates for hands-on access
    "remote_access": [
        _p("AnyDesk", r"\banydesk(\.exe)?\b"),
        _p("TeamViewer", r"\bteamviewer(_service)?(\.exe)?\b"),
        _p("ScreenConnect / ConnectWise Control", r"screenconnect|connectwisecontrol"),
        _p("Atera", r"\batera(agent)?(\.exe)?\b"),
        _p("Splashtop", r"\b(splashtop|srservice|strwinclt)(\.exe)?\b"),
        _p("RustDesk", r"\brustdesk(\.exe)?\b"),
        _p("NetSupport Manager", r"\bclient32\.exe\b|netsupport"),
        _p("Remote Utilities", r"\brutserv(\.exe)?\b|\brfusclient(\.exe)?\b"),
        _p("MeshAgent", r"\bmeshagent(\.exe)?\b"),
        _p("Ammyy Admin", r"\bammyy"),
        _p("Radmin", r"\bradmin(\.exe)?\b|\brserver3(\.exe)?\b"),
        _p("SimpleHelp", r"simplehelp|remote access\.exe"),
        _p("Tactical RMM", r"tacticalrmm|\btacticalagent"),
        _p("LogMeIn", r"\blogmein(\.exe)?\b|\blmiguardiansvc"),
        _p("TightVNC / UltraVNC / RealVNC", r"\b(tvnserver|winvnc|vncserver|vncviewer)(\.exe)?\b"),
        _p("Chrome Remote Desktop", r"remoting_host(\.exe)?"),
    ],
    # T1572 Protocol Tunneling / T1090 Proxy
    "tunneling": [
        _p("ngrok", r"\bngrok(\.exe)?\b"),
        _p("chisel", r"\bchisel(\.exe)?\s+(client|server)\b"),
        _p("plink / ssh remote forward", r"\b(plink|ssh)(\.exe)?\b.*\s-R\s*\d"),
        _p("frp", r"\bfrp[cs](\.exe)?\b"),
        _p("ligolo", r"\bligolo|\bligolo-ng"),
        _p("Cloudflare tunnel", r"\bcloudflared(\.exe)?\b.*\btunnel\b"),
        _p("gost / iox / revsocks", r"\b(gost|iox|revsocks|rsocx)(\.exe)?\b"),
        _p("netsh portproxy", r"netsh(\.exe)?\s+.*interface\s+portproxy\s+add"),
        _p("socat relay", r"\bsocat\b.*tcp(4|6)?-listen"),
        _p("Tor client", r"(^|[\\/\s])tor(\.exe)?(\s|$)|\\tor\\|/tor/|taskdata\\tor|\btorrc\b|--socksport"),
    ],
    # T1496 Resource Hijacking - cryptominers
    "cryptominer": [
        _p("XMRig", r"\bxmrig(\.exe)?\b"),
        _p("stratum mining pool", r"stratum\+(tcp|ssl|tls)://"),
        _p("miner donate-level flag", r"--donate-level"),
        _p("miner pool arguments", r"(\s-o\s+\S+:(3333|4444|5555|7777|14444|14433|45700)\b|--algo[= ](rx/0|cn/|kawpow))"),
        _p("NBMiner / PhoenixMiner / lolMiner / T-Rex", r"\b(nbminer|phoenixminer|lolminer|t-rex|teamredminer|gminer)\b"),
        _p("known mining pool", r"(minexmr|supportxmr|nanopool|moneroocean|hashvault|2miners|f2pool|c3pool)\."),
    ],
    # T1087 / T1069 / T1482 / T1018 / T1016 discovery commands typical of hands-on intrusions
    "discovery": [
        _p("AdFind", r"\badfind(\.exe)?\b"),
        _p("BloodHound / SharpHound", r"sharphound|bloodhound|invoke-bloodhound"),
        _p("nltest domain trusts", r"nltest(\.exe)?\s+.*/(domain_trusts|dclist|all_trusts)"),
        _p("net group domain admins", r"net1?(\.exe)?\s+group\s+.*(domain admins|enterprise admins|domain computers)"),
        _p("net user /domain", r"net1?(\.exe)?\s+(user|accounts)\s+.*/domain"),
        _p("Get-AD* / PowerView", r"get-ad(user|computer|group|domain)|get-net(user|computer|group|domain)|powerview"),
        _p("dsquery", r"\bdsquery(\.exe)?\s+\*?\s*(user|computer|group|subnet|\*)"),
        _p("network scanner", r"\b(advanced_ip_scanner|advanced ip scanner|netscan\.exe|angry ?ip|softperfect|nmap|masscan|rustscan)\b"),
        _p("whoami /all + groups", r"whoami(\.exe)?\s+/(all|groups|priv)"),
    ],
    # Credential theft beyond reading LSASS (which lsass_credential_dump covers)
    "credential_tools": [
        _p("Rubeus / Kerberoasting", r"\brubeus\b|kerberoast|invoke-kerberoast|asreproast"),
        _p("DCSync", r"lsadump::dcsync|\bdcsync\b|secretsdump"),
        _p("SAM / SECURITY / SYSTEM hive export", r"reg(\.exe)?\s+save\s+.*hklm\\+(sam|security|system)\b"),
        _p("NTDS.dit copy", r"ntds\.dit|ntdsutil(\.exe)?.*\b(ifm|ac i ntds)\b|vssadmin(\.exe)?\s+create\s+shadow"),
        _p("Browser / password-store theft", r"\b(lazagne|sharpchrome|sharpdpapi|seatbelt|mimipenguin|hackbrowserdata|chromepass|webbrowserpassview)\b"),
        _p("Credential prompt phish", r"(Get-Credential|CredUIPromptForCredentials).*-Message"),
        _p("keychain dump (macOS)", r"security\s+(dump-keychain|find-generic-password\s+.*-w|find-internet-password)"),
        _p("shadow file read (Linux)", r"\b(cat|cp|tar|base64)\b.*\s/etc/shadow\b|unshadow|john\s"),
    ],
    # T1562.001-style defence impairment (ATT&CK T1685 in current releases)
    "defense_impairment": [
        _p("Defender disabled via PowerShell", r"set-mppreference\s+.*-disable\w+\s+(\$?true|1)"),
        _p("Defender exclusion added", r"add-mppreference\s+.*-exclusion(path|process|extension)"),
        _p("Defender service stopped", r"(sc|net1?)(\.exe)?\s+(stop|config|delete)\s+\"?(windefend|wdnissvc|sense|wdboot|wdfilter)\b"),
        _p("firewall turned off", r"netsh(\.exe)?\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)"),
        _p("security tool killed", r"taskkill(\.exe)?\s+.*/im\s+\"?(msmpeng|mssense|csfalcon|cb|sentinel|cylance|sophos|mcshield|ekrn|avp|bdagent)"),
        _p("safe-mode boot for evasion", r"bcdedit(\.exe)?\s+.*safeboot"),
        _p("EDR-killer tooling", r"\b(edrsilencer|edrsandblast|backstab|terminator|aukill|killav|gmer)\b"),
        _p("Linux: SELinux / auditd / firewall off", r"setenforce\s+0|systemctl\s+(stop|disable)\s+(auditd|firewalld|apparmor|falcon-sensor)|ufw\s+disable|iptables\s+-F"),
        _p("macOS: Gatekeeper / quarantine off", r"spctl\s+--master-disable|xattr\s+-[dr]+\s+com\.apple\.quarantine"),
        _p("files hidden with attrib", r"attrib(\.exe)?\s+\+h\b"),
        _p("permissions opened to everyone", r"icacls(\.exe)?\s+.*/grant\s+\"?(everyone|\*s-1-1-0)[\":]"),
    ],
    # T1489 Service Stop - done right before encryption
    "service_stop": [
        _p("backup / database services stopped",
           r"(net1?|sc)(\.exe)?\s+stop\s+\"?(\w*(sql|veeam|backup|vss|sophos|exchange|msexchange|oracle|mysql|postgres|sap|bacula|acronis|wsbexchange|memtas|mepocs|svc\$)\w*)"),
        _p("mass process kill", r"taskkill(\.exe)?\s+/f\s+/im\s+\"?(sql|oracle|ocssd|dbsnmp|synctime|agntsvc|isqlplussvc|xfssvccon|mydesktopservice|ocautoupds|encsvc|firefox|tbirdconfig|mydesktopqos|ocomm|dbeng50|sqbcoreservice|excel|infopath|msaccess|mspub|onenote|outlook|powerpnt|steam|thebat|thunderbird|visio|winword|wordpad|notepad)"),
        _p("services disabled en masse", r"Get-Service\s+.*\|\s*Stop-Service|sc(\.exe)?\s+config\s+\S+\s+start=\s*disabled"),
        _p("Linux: databases / VMs stopped", r"(systemctl|service)\s+stop\s+(mysql|mariadb|postgres|mongod|docker|libvirtd)|esxcli\s+vm\s+process\s+kill|vim-cmd\s+vmsvc/power\.off"),
    ],
    # T1567.002 / T1048 data theft tools
    "exfil_tools": [
        _p("rclone", r"\brclone(\.exe)?\b"),
        _p("MEGAsync / megacmd", r"\bmega(sync|cmd|-cmd|cmdserver|-put)(\.exe)?\b"),
        _p("restic / FileZilla / WinSCP to remote", r"\brestic(\.exe)?\b.*\b(backup|-r)\b|\bwinscp(\.com|\.exe)?\b.*\b(put|sync)\b"),
        _p("curl / wget upload", r"\b(curl|wget)(\.exe)?\b.*(-T\s|--upload-file|-F\s+\S*=@|--post-file)"),
        _p("transfer.sh / file-sharing site", r"(transfer\.sh|file\.io|anonfiles|gofile\.io|temp\.sh|bashupload)"),
        _p("Exmatter / StealBit style tool", r"\b(exmatter|stealbit|sendspace)\b"),
    ],
    # Persistence being set up from a command line (the registry change itself may not be in memory)
    "persistence_commands": [
        _p("Run key written", r"reg(\.exe)?\s+add\s+\S*\\+(currentversion\\+run(once)?|policies\\+explorer\\+run)\b"),
        _p("IFEO debugger", r"image file execution options\\+\S+.*\b(debugger|globalflag)\b"),
        _p("Winlogon Userinit/Shell", r"winlogon\b.*\b(userinit|shell)\b"),
        _p("WMI event subscription", r"(__eventfilter|commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding)|root\\+subscription"),
        _p("service created", r"sc(\.exe)?\s+(\\\\\S+\s+)?create\s+\S+\s+.*binpath=|new-service\s+-name"),
        _p("scheduled task created", r"schtasks(\.exe)?\s+/create\b|register-scheduledtask"),
        _p("startup folder write", r"\\start menu\\programs\\startup\\"),
        _p("AppInit / LSA / netsh helper DLL", r"appinit_dlls|\\lsa\\+(security packages|authentication packages|notification packages)|netsh(\.exe)?\s+add\s+helper"),
        _p("Linux: cron", r"crontab\s+-|/etc/cron|/var/spool/cron"),
        _p("Linux: systemd service", r"systemctl\s+enable\s+\S+|/etc/systemd/system/\S+\.service"),
        _p("Linux: rc.local", r"/etc/rc\.local|/etc/init\.d/\S+"),
        _p("Linux: ld.so.preload", r"/etc/ld\.so\.preload"),
        _p("macOS: LaunchAgent / LaunchDaemon", r"launchctl\s+(load|bootstrap)\b|/library/launch(agents|daemons)/"),
    ],
}

PACKS["lateral_tools"] = [
    _p("PsExec / PAExec / RemCom service", r"\b(psexec(64)?|psexesvc|paexec|remcom(svc)?|csexec)(\.exe)?\b"),
    _p("Impacket", r"\b(wmiexec|smbexec|atexec|psexec|dcomexec)\.py\b|impacket"),
    _p("WinRM / PowerShell remoting", r"\bwinrs(\.exe)?\s+-r:|invoke-command\s+.*-computername|enter-pssession\s"),
    _p("SharpRDP / remote RDP execution", r"sharprdp|mstsc(\.exe)?\s+.*/restrictedadmin"),
    _p("remote service creation", r"sc(\.exe)?\s+\\\\\S+\s+(create|start|config)\b"),
    _p("remote scheduled task", r"schtasks(\.exe)?\s+.*/s\s+\S+.*/create|schtasks(\.exe)?\s+/create\s+.*/s\s+\S+"),
]

# Parent -> child patterns: (label, parent regex, child regex)
PARENT_PACKS: Dict[str, List[Tuple[str, "re.Pattern[str]", "re.Pattern[str]"]]] = {
    # T1505.003 Web Shell: a web or application server starting a shell
    "webshell": [
        ("web server started a shell",
         re.compile(r"^(w3wp|httpd|nginx|apache2?|php-cgi|php-fpm\S*|tomcat\d*|java|javaw|node|sqlservr|"
                    r"umworkerprocess|ws_tomcatservice|jboss|weblogic|confluence|lighttpd|caddy|uwsgi|gunicorn)(\.exe)?$", re.I),
         re.compile(r"^(cmd|powershell|pwsh|sh|bash|dash|zsh|ksh|csh|whoami|net1?|nltest|certutil|bitsadmin|"
                    r"wget|curl|nc|ncat|python\d?|perl|rundll32|regsvr32|mshta|wmic|hostname|ipconfig|ifconfig|id|uname)(\.exe)?$", re.I)),
    ],
    # T1548.002 UAC bypass: auto-elevating binaries that should never start a shell
    "uac_bypass": [
        ("auto-elevating binary started a program",
         re.compile(r"^(fodhelper|computerdefaults|sdclt|eventvwr|slui|wsreset|changepk|cmstp|dccw|"
                    r"perfmon|recdisc|sysprep|osk)(\.exe)?$", re.I),
         re.compile(r"^(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|conhost_x|"
                    r"certutil|bitsadmin|python\d?|.*\.tmp)(\.exe)?$", re.I)),
    ],
    # T1059.004 reverse shell / interactive shell under an unusual parent (Linux / macOS)
    "unix_shell_from_service": [
        ("service process started a shell",
         re.compile(r"^(httpd|nginx|apache2?|php-fpm\S*|java|node|mysqld|postgres|redis-server|"
                    r"cupsd|exim4?|postfix|smbd|vsftpd|tomcat\d*|jenkins)$", re.I),
         re.compile(r"^(sh|bash|dash|zsh|ksh|python\d?(\.\d+)?|perl|nc|ncat|socat)$", re.I)),
    ],
}

# Reverse-shell one-liners (all OSes): command-line patterns
REVERSE_SHELL = [
    _p("bash /dev/tcp reverse shell", r"(bash|sh)\s+-i\s+.*[<>]&?\s*/dev/(tcp|udp)/"),
    _p("netcat with -e", r"\b(nc|ncat|netcat)(\.exe)?\b.*\s-(e|c)\s+\S*(sh|cmd|powershell)"),
    _p("socat exec", r"\bsocat\b.*exec:.*(sh|bash|cmd)"),
    _p("python pty / socket shell", r"python\d?(\.\d+)?\s+-c\s+.*(pty\.spawn|socket\.socket).*"),
    _p("perl / ruby / php socket shell", r"\b(perl|ruby|php)\b\s+-(e|r)\s+.*(socket|fsockopen|TCPSocket)"),
    _p("mkfifo shell", r"mkfifo\s+\S+.*\|\s*(/bin/)?(sh|bash).*\|\s*(nc|ncat|openssl)"),
    _p("PowerShell TCP client shell", r"system\.net\.sockets\.tcpclient.*(getstream|iex|invoke-expression)"),
]
PACKS["reverse_shell"] = REVERSE_SHELL

# ATT&CK technique per pattern (default: the pack's technique).  A finding maps only to the
# techniques of the patterns that actually matched.
PACK_TECHNIQUE = {
    "remote_access": "T1219.002", "tunneling": "T1572", "cryptominer": "T1496.001", "discovery": "T1087.002",
    "credential_tools": "T1555", "defense_impairment": "T1685", "service_stop": "T1489",
    "exfil_tools": "T1567.002", "persistence_commands": "T1547.001", "reverse_shell": "T1059",
    "lateral_tools": "T1021",
}
LABEL_TECHNIQUE = {
    "netsh portproxy": "T1090", "socat relay": "T1090", "Tor client": "T1090.003",
    "permissions opened to everyone": "T1222.001",
    "BloodHound / SharpHound": "T1087.002", "nltest domain trusts": "T1482",
    "net group domain admins": "T1069.002", "network scanner": "T1046", "whoami /all + groups": "T1033",
    "Rubeus / Kerberoasting": "T1558.003", "DCSync": "T1003.006",
    "SAM / SECURITY / SYSTEM hive export": "T1003.002", "NTDS.dit copy": "T1003.003",
    "Browser / password-store theft": "T1555.003", "Impacket": "T1021.002",
    "Credential prompt phish": "T1056.002", "keychain dump (macOS)": "T1555.001",
    "shadow file read (Linux)": "T1003.008",
    "firewall turned off": "T1686", "safe-mode boot for evasion": "T1688",
    "Linux: SELinux / auditd / firewall off": "T1685",
    "curl / wget upload": "T1048", "transfer.sh / file-sharing site": "T1567",
    "Exmatter / StealBit style tool": "T1041",
    "IFEO debugger": "T1546.012", "Winlogon Userinit/Shell": "T1547.004",
    "WMI event subscription": "T1546.003", "service created": "T1543.003",
    "scheduled task created": "T1053.005", "AppInit / LSA / netsh helper DLL": "T1546.010",
    "Linux: cron": "T1053.003", "Linux: systemd service": "T1543.002", "Linux: rc.local": "T1037.004",
    "Linux: ld.so.preload": "T1574.006", "macOS: LaunchAgent / LaunchDaemon": "T1543.001",
    "files hidden with attrib": "T1564.001",
    "PsExec / PAExec / RemCom service": "T1569.002", "Impacket": "T1021.002",
    "WinRM / PowerShell remoting": "T1021.006", "SharpRDP / remote RDP execution": "T1021.001",
    "remote service creation": "T1569.002", "remote scheduled task": "T1053.005",
    "bash /dev/tcp reverse shell": "T1059.004", "mkfifo shell": "T1059.004",
    "PowerShell TCP client shell": "T1059.001",
}


def technique_of(pack: str, label: str) -> str:
    return LABEL_TECHNIQUE.get(label, PACK_TECHNIQUE.get(pack, ""))


def _subject(p: dict) -> str:
    return f"{p.get('name', '')} {p.get('cmdline', '') or basename(p.get('path', ''))}"


def _compiled_extra(params: Dict[str, Any]) -> List[Pat]:
    out = []
    for e in params.get("extra", []) or []:
        rx = safe_regex(e.get("regex"))
        if rx:
            out.append((s(e.get("label")) or rx.pattern, rx))
    return out


def _allowed(params: Dict[str, Any], ctx: Ctx, p: dict) -> bool:
    """Per-rule allowlist (params.allow) plus the baseline's process allowlist for this pack."""
    names = [s(x).lower() for x in (params.get("allow_processes") or [])]
    names += [s(x).lower() for x in (ctx.bl("allowed_tools", {}) or {}).get(params.get("pack", ""), [])]
    name = s(p.get("name")).lower()
    return bool(name) and any(name == n or basename(s(p.get("path"))).lower() == n for n in names)


@engine("process_patterns", requires=PROC_REQ)
def process_patterns(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """Processes whose name or command line matches the selected pack."""
    pack = s(params.get("pack"))
    pats: Sequence[Pat] = list(PACKS.get(pack, [])) + _compiled_extra(params)
    out = []
    for p in processes(ctx).values():
        if _allowed(params, ctx, p):
            continue
        subj = _subject(p)
        for label, rx in pats:
            m = rx.search(subj)
            if m:
                ev = {"pid": p["pid"], "name": p.get("name", ""), "indicator": label,
                      "match": m.group(0)[:120]}
                tech = technique_of(pack, label)
                if tech:
                    ev["technique"] = tech
                if p.get("cmdline"):
                    ev["command_line"] = p["cmdline"][:500]
                if p.get("path"):
                    ev["path"] = p["path"]
                if p.get("exit_time"):
                    ev["Notes"] = "Process had exited; its command line was still in memory."
                out.append(ev)
                break
    return unique(out, ("pid", "indicator"))


@engine("parent_child_patterns", requires=PROC_REQ)
def parent_child_patterns(ctx: Ctx, params: Dict[str, Any]) -> List[dict]:
    """A child process started by a parent that should never start it."""
    pack = s(params.get("pack"))
    table = processes(ctx)
    out = []
    for p in table.values():
        parent = table.get(s(p.get("ppid")))
        if not parent:
            continue
        pname, cname = s(parent.get("name")), s(p.get("name"))
        for label, prx, crx in PARENT_PACKS.get(pack, []):
            if prx.search(pname) and crx.search(cname):
                out.append({"pid": p["pid"], "name": cname, "ppid": parent["pid"], "parent": pname,
                            "command_line": s(p.get("cmdline"))[:500], "indicator": label,
                            "technique": {"webshell": "T1505.003", "uac_bypass": "T1548.002",
                                          "unix_shell_from_service": "T1059.004"}.get(pack, "")})
                break
    return unique(out, ("pid", "indicator"))
