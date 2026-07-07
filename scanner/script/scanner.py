"""
Aegis Script Analyzer
Detects malicious patterns in scripts: Python, JavaScript, PowerShell, Bash, Batch, VBScript, Lua, PHP, Ruby, Perl.
"""
import asyncio
import base64
import math
import re
from pathlib import Path

from scanner.risk.engine import ModuleResult
from utils.logging_setup import get_logger

logger = get_logger("scanner.script")

GENERIC_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'EICAR-STANDARD-ANTIVIRUS-TEST-FILE', re.I), "EICAR antivirus test file", 100),
    (re.compile(r'discord(?:app)?\.com/api/webhooks/\d+/[\w-]+', re.I), "Discord webhook URL", 80),
    (re.compile(r'discord\s*token|gettoken|steal.*token|grab.*token|token.*grabber', re.I), "Token grabber pattern", 90),
    (re.compile(r'local\s*storage.*discord|appdata.*discord|roaming.*discord', re.I), "Discord data access", 75),
    (re.compile(r'leveldb.*discord|discord.*leveldb', re.I), "Discord LevelDB access", 80),
    (re.compile(r'stratum\+(?:tcp|ssl|tls)://', re.I), "Crypto mining pool connection", 90),
    (re.compile(r'xmrig|nicehash|ethminer|cgminer|bfgminer|cpuminer|minergate', re.I), "Crypto miner tool reference", 90),
    (re.compile(r'cpu.?threads|hash.?rate|mining.?pool', re.I), "Mining configuration", 60),
    (re.compile(r'socket\.connect\s*\(|socket\.create_connection', re.I), "Raw socket connection", 45),
    (re.compile(r'/bin/bash\s+-i|/bin/sh\s+-i', re.I), "Interactive shell via socket", 85),
    (re.compile(r'bash\s*-i\s*>&\s*/dev/tcp/', re.I), "Bash TCP redirect shell", 95),
    (re.compile(r'nc\s+-e\s*/bin|netcat.*-e|ncat.*-e', re.I), "Netcat reverse shell", 90),
    (re.compile(r'reverse.shell|shell.reverse|revshell', re.I), "Reverse shell indicator", 85),
    (re.compile(r'\bexec\s*\(|\beval\s*\(', re.I), "Dynamic code execution", 60),
    (re.compile(r'__import__\s*\(|importlib\.import_module', re.I), "Dynamic import", 40),
    (re.compile(r'compile\s*\(.*exec', re.I), "Compiled code execution", 65),
    (re.compile(r'os\.remove|os\.unlink|shutil\.rmtree', re.I), "File deletion", 30),
    (re.compile(r'chmod\s*\+x|chmod\s*777|os\.chmod.*0o777', re.I), "Executable permission grant", 45),
    (re.compile(r'os\.environ\[[\"\'](?:password|passwd|pwd|secret|token|key)[\"\']\]', re.I), "Password env var access", 70),
    (re.compile(r'keylogger|onkeypress|keydown.*send|keystroke', re.I), "Keylogging pattern", 85),
    (re.compile(r'GetAsyncKeyState|keyboard\.on_press|pynput\.keyboard', re.I), "Key state polling", 80),
    (re.compile(r'clipboard|pyperclip|win32clipboard|GetClipboardData', re.I), "Clipboard access", 50),
    (re.compile(r'screenshot|ImageGrab\.grab|PIL\.ImageGrab|pyautogui\.screenshot', re.I), "Screen capture", 60),
    (re.compile(r'requests\.(?:get|post)\s*\([\"\']https?://', re.I), "HTTP request to remote host", 35),
    (re.compile(r'urllib\.request\.urlopen|http\.client\.HTTPConnection', re.I), "HTTP request", 30),
    (re.compile(r'curl\s+.*https?://|wget\s+https?://', re.I), "curl/wget download", 45),
    (re.compile(r'crontab\s+-[el]|/etc/cron\.d?/', re.I), "Cron persistence", 65),
    (re.compile(r'\.bashrc|\.bash_profile|\.profile', re.I), "Shell profile persistence", 40),
    (re.compile(r'HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER', re.I), "Registry access", 45),
    (re.compile(r'reg\s+add|reg\s+delete|RegSetValueEx', re.I), "Registry modification", 60),
    (re.compile(r'schtasks\s*/create|at\.exe\s+/every', re.I), "Scheduled task creation", 65),
    (re.compile(r'createschedule|schtasks|scheduled.?task', re.I), "Scheduled task pattern", 50),
    (re.compile(r'base64\s*\.b64decode|b64decode\s*\(', re.I), "Base64 decoding", 45),
    (re.compile(r'atob\s*\(|btoa\s*\(', re.I), "Base64 JS decode/encode", 35),
    (re.compile(r'format\s+[a-z]:|format\s+/fs', re.I), "Disk format command", 95),
    (re.compile(r'del\s+/[fsq]|rmdir\s+/s|rm\s+-rf\s+/', re.I), "Recursive deletion", 70),
    (re.compile(r'net\s+user\s+/add|net\s+localgroup\s+administrators', re.I), "User account manipulation", 85),
    (re.compile(r'netsh.*(?:firewall|advfirewall)', re.I), "Firewall modification", 75),
    (re.compile(r'/etc/shadow|/etc/passwd|/etc/sudoers', re.I), "Sensitive system file access", 80),
    (re.compile(r'msfvenom|metasploit|meterpreter|cobalt.?strike', re.I), "Exploit framework reference", 95),
    (re.compile(r'shellcode|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){10,}', re.I), "Shellcode pattern", 90),
]

POWERSHELL_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'powershell(?:\.exe)?\s+.*-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/]{20,}', re.I), "Encoded PowerShell command", 75),
    (re.compile(r'invoke-(?:expression|iex|webrequest|restmethod|mimikatz|bloodhound)', re.I), "Invoke-* web/exec command", 65),
    (re.compile(r'new-object\s+(?:net|system)\.webclient', re.I), "PowerShell WebClient", 65),
    (re.compile(r'-executionpolicy\s+(?:bypass|unrestricted|remotesigned)', re.I), "Policy bypass", 70),
    (re.compile(r'add-membertype|reflection\.assembly::loadwithpartialname', re.I), "Assembly reflection", 65),
    (re.compile(r'invoke-shellcommand|invoke-expression|invoke-command', re.I), "Remote command execution", 60),
    (re.compile(r'-windowstyle\s+hidden|-noprofile|-noninteractive', re.I), "Hidden window execution", 55),
    (re.compile(r'set-itemproperty.*currentversion\\run', re.I), "Registry persistence via PS", 75),
]

PHP_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'system\s*\(|passthru\s*\(|exec\s*\(|shell_exec\s*\(|popen\s*\(', re.I), "PHP shell command execution", 75),
    (re.compile(r'eval\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzdecode)', re.I), "PHP obfuscated eval", 85),
    (re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[', re.I), "PHP superglobal access", 25),
    (re.compile(r'preg_replace\s*\([\"\']/.*/e', re.I), "PHP preg_replace /e eval", 80),
    (re.compile(r'assert\s*\(\s*\$', re.I), "PHP assert() code execution", 70),
    (re.compile(r'file_get_contents\s*\([\"\']https?://', re.I), "PHP remote file include", 55),
    (re.compile(r'include\s*[\"\']https?://', re.I), "PHP remote include", 80),
    (re.compile(r'create_function\s*\(', re.I), "PHP create_function (deprecated exec)", 60),
]

BASH_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r'curl\s+.*\|\s*(?:bash|sh)|wget\s+.*\|\s*(?:bash|sh)', re.I), "Pipe from URL to shell", 90),
    (re.compile(r'base64\s+-d\s+.*\|\s*(?:bash|sh)', re.I), "Base64 decode pipe to shell", 85),
    (re.compile(r'chmod\s+\+x\s+\S+\s*&&\s*\./', re.I), "Make executable and run", 70),
    (re.compile(r'echo\s+.*>>\s*/etc/cron', re.I), "Write to cron", 80),
    (re.compile(r'iptables\s+-F|ufw\s+disable|systemctl\s+stop\s+firewall', re.I), "Firewall disable", 75),
    (re.compile(r'passwd\s+root|usermod.*-p', re.I), "Root password change", 80),
    (re.compile(r'nohup.*&\s*$|&\s*disown', re.I), "Background process detachment", 40),
]

JAVASCRIPT_PATTERNS: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r"require\s*\([\"']child_process[\"']\)", re.I), "Node.js child process module", 55),
    (re.compile(r"require\s*\([\"']net[\"']\)(?:[\s\S]{0,100})\.connect", re.I), "Node.js network connection", 45),
    (re.compile(r'Function\s*\([\"\']\s*return\s+this', re.I), "Global scope escape", 50),
    (re.compile(r'XMLHttpRequest|fetch\s*\(.*https?://', re.I), "HTTP request", 25),
    (re.compile(r'window\.location\s*=\s*[\"\']https?://', re.I), "Page redirect", 35),
    (re.compile(r'document\.cookie', re.I), "Cookie access", 40),
    (re.compile(r'localStorage\s*\[|sessionStorage\s*\[', re.I), "Local storage access", 20),
    (re.compile(r'obfuscator|javascript.*obfus', re.I), "JS obfuscator reference", 50),
]

OBFUSCATION_INDICATORS: list[re.Pattern] = [
    re.compile(r'chr\s*\(\d+\)\s*\+\s*chr\s*\(\d+\)', re.I),
    re.compile(r'String\.fromCharCode\(\d+,\s*\d+', re.I),
    re.compile(r'\$[a-z]{1,3}\d*\s*=\s*[\"\'][A-Za-z0-9+/]{30,}', re.I),
    re.compile(r'\[char\]\d+\+\[char\]\d+', re.I),
    re.compile(r'(\w)\1{10,}'),
    re.compile(r'\\u[0-9a-f]{4}(?:\\u[0-9a-f]{4}){5,}', re.I),
    re.compile(r'\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){10,}', re.I),
    re.compile(r'[A-Za-z0-9+/]{100,}={0,2}'),
]

ENCODING_PATTERNS: list[re.Pattern] = [
    re.compile(r'[A-Za-z0-9+/]{40,}={0,2}'),
    re.compile(r'(?:0x)?[0-9a-fA-F]{2}(?:\s*,\s*(?:0x)?[0-9a-fA-F]{2}){15,}'),
]

SCRIPT_TYPE_PATTERNS: dict[str, list[str]] = {
    "powershell": [".ps1", ".psm1", ".psd1"],
    "python": [".py", ".pyw"],
    "javascript": [".js", ".mjs", ".cjs", ".jsx", ".ts"],
    "php": [".php", ".php3", ".php4", ".php5", ".phtml"],
    "bash": [".sh", ".bash", ".zsh", ".ksh"],
    "batch": [".bat", ".cmd"],
    "vbscript": [".vbs", ".vbe"],
    "lua": [".lua"],
    "ruby": [".rb"],
    "perl": [".pl"],
}


async def scan_script(path: Path) -> ModuleResult:
    """Asynchronously scan a script file for malicious patterns."""
    return await asyncio.to_thread(_scan_sync, path)


def _scan_sync(path: Path) -> ModuleResult:
    """Synchronous script analysis implementation."""
    try:
        content = path.read_bytes()
    except Exception as exc:
        return ModuleResult(module_name="script", risk_score=0, error=str(exc))

    ext = path.suffix.lower()
    script_type = "unknown"
    for stype, exts in SCRIPT_TYPE_PATTERNS.items():
        if ext in exts:
            script_type = stype
            break

    text = content.decode("utf-8", errors="replace")

    decoded_segments = _decode_segments(text)
    analysis_text = text + "\n".join(decoded_segments)

    detection_names: list[str] = []
    detection_reasons: list[str] = []
    scores: list[int] = []
    seen: set[str] = set()

    for pattern, description, score in GENERIC_PATTERNS:
        matches = pattern.findall(analysis_text)
        if matches and description not in seen:
            seen.add(description)
            scores.append(score)
            detection_names.append(f"Script:{description.replace(' ', '_')[:40]}")
            sample = str(matches[0])[:80]
            detection_reasons.append(f"Script indicator: {description} — `{sample}`")

    type_patterns = []
    if script_type == "powershell":
        type_patterns = POWERSHELL_PATTERNS
    elif script_type == "php":
        type_patterns = PHP_PATTERNS
    elif script_type in ("bash",):
        type_patterns = BASH_PATTERNS
    elif script_type in ("javascript",):
        type_patterns = JAVASCRIPT_PATTERNS

    for pattern, description, score in type_patterns:
        matches = pattern.findall(analysis_text)
        if matches and description not in seen:
            seen.add(description)
            scores.append(score)
            detection_names.append(f"Script:{script_type.title()}:{description.replace(' ', '_')[:35]}")
            sample = str(matches[0])[:80]
            detection_reasons.append(f"[{script_type.upper()}] {description} — `{sample}`")

    obfuscation_score = _check_obfuscation(text)
    if obfuscation_score > 0:
        scores.append(obfuscation_score)
        detection_names.append("Script:Obfuscation")
        detection_reasons.append("Code obfuscation techniques detected")

    if decoded_segments:
        scores.append(40)
        detection_names.append("Script:EncodedPayload")
        detection_reasons.append(
            f"Found {len(decoded_segments)} encoded payload(s) that decoded to readable content"
        )

    entropy = _entropy_score(content)
    if entropy > 7.0:
        scores.append(40)
        detection_names.append("Script:HighEntropy")
        detection_reasons.append(f"Script file has high entropy ({entropy:.2f}/8.0) — possible embedded payload")

    risk_score = min(100, max(scores, default=0))
    return ModuleResult(
        module_name="script",
        risk_score=risk_score,
        detection_names=list(dict.fromkeys(detection_names)),
        detection_reasons=list(dict.fromkeys(detection_reasons)),
        metadata={
            "script_type": script_type,
            "decoded_segments": len(decoded_segments),
            "line_count": text.count("\n"),
            "char_count": len(text),
        },
    )


def _decode_segments(text: str) -> list[str]:
    """Attempt to decode base64 and hex-encoded payloads in the script."""
    decoded = []
    for pattern in ENCODING_PATTERNS:
        for match in pattern.finditer(text):
            candidate = match.group(0).replace(" ", "").replace(",", "")
            try:
                raw = base64.b64decode(candidate + "==")
                if _is_readable(raw):
                    decoded.append(raw.decode("utf-8", errors="replace"))
                    continue
            except Exception:
                pass
            try:
                hex_clean = re.sub(r'0x|,|\s', "", candidate)
                raw = bytes.fromhex(hex_clean)
                if _is_readable(raw):
                    decoded.append(raw.decode("utf-8", errors="replace"))
            except Exception:
                pass
    return decoded[:10]


def _is_readable(data: bytes) -> bool:
    """Check if decoded bytes look like readable text."""
    if len(data) < 8:
        return False
    printable = sum(32 <= b < 127 for b in data)
    return printable / len(data) > 0.7


def _check_obfuscation(text: str) -> int:
    """Score the obfuscation level of a script."""
    hits = sum(1 for p in OBFUSCATION_INDICATORS if p.search(text))
    if hits >= 5:
        return 80
    if hits >= 3:
        return 65
    if hits >= 2:
        return 45
    if hits >= 1:
        return 25
    return 0


def _entropy_score(data: bytes) -> float:
    """Calculate Shannon entropy of data."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / length
            h -= p * math.log2(p)
    return h
