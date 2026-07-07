rule DiscordTokenGrabber
{
    meta:
        description = "Detects Discord token grabbing patterns"
        severity = "critical"
        author = "Aegis"

    strings:
        $s1 = "discord" nocase
        $s2 = "token" nocase
        $s3 = "webhook" nocase
        $s4 = /[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}/ wide ascii

    condition:
        ($s1 and $s2 and $s3) or $s4
}

rule SuspiciousPowerShellEncoded
{
    meta:
        description = "Detects encoded PowerShell commands commonly used in attacks"
        severity = "high"
        author = "Aegis"

    strings:
        $ps1 = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-Enc " nocase
        $enc3 = "-e " nocase
        $bypass = "bypass" nocase

    condition:
        $ps1 and (1 of ($enc*)) and $bypass
}

rule CryptoMinerStratum
{
    meta:
        description = "Detects crypto miner stratum protocol strings"
        severity = "high"
        author = "Aegis"

    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "xmrig" nocase
        $s4 = "monero" nocase
        $s5 = "donate-level" nocase

    condition:
        any of them
}

rule SuspiciousBase64Shellcode
{
    meta:
        description = "Detects base64-encoded shellcode patterns"
        severity = "high"
        author = "Aegis"

    strings:
        $b64_mz = "TVqQAAMAAAAEAAAA" ascii
        $b64_elf = "f0VMRg" ascii
        $exec1 = "exec(" nocase
        $exec2 = "eval(" nocase

    condition:
        ($b64_mz or $b64_elf) and (1 of ($exec*))
}

rule MimikatzStrings
{
    meta:
        description = "Detects Mimikatz credential dumping tool"
        severity = "critical"
        author = "Aegis"

    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa" nocase
        $s3 = "lsadump" nocase
        $s4 = "kerberos::golden" nocase
        $s5 = "privilege::debug" nocase

    condition:
        2 of them
}

rule SuspiciousVBScript
{
    meta:
        description = "Detects suspicious VBScript patterns used in malware droppers"
        severity = "high"
        author = "Aegis"

    strings:
        $s1 = "WScript.Shell" nocase
        $s2 = "CreateObject" nocase
        $s3 = "Shell.Application" nocase
        $dl = "URLDownloadToFile" nocase
        $exec = "ShellExecute" nocase

    condition:
        ($s1 or $s2 or $s3) and ($dl or $exec)
}

rule SuspiciousPDFJavaScript
{
    meta:
        description = "Detects potentially malicious JavaScript in PDF files"
        severity = "medium"
        author = "Aegis"

    strings:
        $js1 = "/JS" ascii
        $js2 = "/JavaScript" ascii
        $eval = "eval(" nocase
        $unescape = "unescape(" nocase
        $open = "/OpenAction" ascii

    condition:
        ($js1 or $js2) and ($eval or $unescape) and $open
}
