/*
 * Aegis Security Engine — Core YARA Rules
 * Original rules implementing industry-standard detection patterns.
 * Not derived from any proprietary source.
 */

// ============================================================
// SHELLCODE DETECTION
// ============================================================

rule Shellcode_Common_Patterns
{
    meta:
        description = "Detects common shellcode byte sequences and patterns"
        severity = "high"
        category = "shellcode"
    strings:
        // x86/x64 NOP sleds
        $nop_sled = { 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 }
        // Common shellcode prefixes (GetPC tricks)
        $getpc_call = { E8 00 00 00 00 58 }
        $getpc_fpu  = { D9 EE D9 74 24 F4 58 }
        // INT3 breakpoint sleds (debugger artifacts in shellcode)
        $int3_sled  = { CC CC CC CC CC CC CC CC CC CC }
        // Common shellcode XOR decode loops
        $xor_loop   = { 31 C9 31 DB 31 D2 31 F6 31 FF }
        // Windows API hash resolution stubs
        $api_hash1  = { 60 89 E5 31 D2 64 8B 52 30 }
        $api_hash2  = { 31 FF 31 C0 AC 3C 61 7C 02 2C 20 C1 CF 0D }
    condition:
        2 of them
}

rule Shellcode_Encoded_Payload
{
    meta:
        description = "Detects encoded/obfuscated shellcode in scripts and documents"
        severity = "high"
        category = "shellcode"
    strings:
        // Base64-encoded MZ header (PE file)
        $b64_mz     = "TVqQAAMAAAAEAAAA" ascii nocase
        // Hex-encoded MZ header
        $hex_mz     = "4d5a9000" ascii nocase
        // PowerShell base64 shellcode pattern
        $ps_b64     = /\[System\.Convert\]::FromBase64String\(/ ascii nocase
        // Byte array shellcode in PS
        $ps_bytes   = /\$[a-zA-Z]+\s*=\s*\[byte\[\]\]/ ascii nocase
    condition:
        any of them
}

// ============================================================
// TOKEN GRABBER DETECTION (Discord-specific)
// ============================================================

rule Discord_Token_Grabber
{
    meta:
        description = "Detects Discord token grabbing behavior"
        severity = "critical"
        category = "token_grabber"
    strings:
        $discord_path1  = "\\Discord\\Local Storage\\leveldb" ascii wide nocase
        $discord_path2  = "\\discordapp\\Local Storage" ascii wide nocase
        $discord_path3  = "discord_token" ascii wide nocase
        $token_regex    = /[\"']([A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27})[\"']/ ascii
        $webhook_post   = /discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/ ascii nocase
        $login_data     = "Login Data" ascii wide nocase
        $level_db       = "leveldb" ascii wide nocase
        $gettoken       = "GetToken" ascii wide nocase
        $steal_token    = /steal.*token|grab.*token|token.*grab|token.*steal/ ascii nocase
        $injector       = "injection" ascii wide nocase
    condition:
        ($webhook_post and ($discord_path1 or $discord_path2 or $discord_path3)) or
        ($token_regex and $webhook_post) or
        (3 of ($discord_path*, $token_regex, $webhook_post, $gettoken, $steal_token, $injector))
}

rule Browser_Credential_Stealer
{
    meta:
        description = "Detects browser credential and cookie theft patterns"
        severity = "critical"
        category = "credential_theft"
    strings:
        $chrome_path    = "\\Google\\Chrome\\User Data" ascii wide nocase
        $firefox_path   = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $edge_path      = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $opera_path     = "\\Opera Software\\Opera" ascii wide nocase
        $login_data     = "Login Data" ascii wide
        $cookies_db     = "Cookies" ascii wide
        $web_data       = "Web Data" ascii wide
        $steal_creds    = /steal.*(?:password|credential|cookie)|(?:password|credential|cookie).*steal/ ascii nocase
        $decrypt_pwd    = "CryptUnprotectData" ascii wide nocase
        $chromium_key   = "Local State" ascii wide nocase
    condition:
        (2 of ($chrome_path, $firefox_path, $edge_path, $opera_path)) or
        ($login_data and $decrypt_pwd) or
        ($login_data and $chromium_key and $cookies_db)
}

// ============================================================
// CRYPTOCURRENCY MINING
// ============================================================

rule Crypto_Miner_Stratum
{
    meta:
        description = "Detects cryptocurrency mining pool connection strings"
        severity = "high"
        category = "cryptominer"
    strings:
        $stratum1   = "stratum+tcp://" ascii nocase
        $stratum2   = "stratum+ssl://" ascii nocase
        $stratum3   = "stratum+tls://" ascii nocase
        $pool1      = "mining." ascii nocase
        $pool2      = "pool." ascii nocase
        $miner1     = "xmrig" ascii nocase wide
        $miner2     = "nicehash" ascii nocase
        $miner3     = "ethminer" ascii nocase
        $miner4     = "cgminer" ascii nocase
        $miner5     = "bfgminer" ascii nocase
        $miner6     = "cpuminer" ascii nocase
        $miner7     = "minergate" ascii nocase
        $xmr        = "monero" ascii nocase
        $hashrate   = "hashrate" ascii nocase wide
        $cpu_cores  = "cpu-threads" ascii nocase
    condition:
        any of ($stratum*) or
        (2 of ($miner*)) or
        ($hashrate and ($pool1 or $pool2)) or
        ($cpu_cores and $xmr)
}

// ============================================================
// RANSOMWARE INDICATORS
// ============================================================

rule Ransomware_FileEncryption_Behavior
{
    meta:
        description = "Detects file encryption behavior common in ransomware"
        severity = "critical"
        category = "ransomware"
    strings:
        $ransom_note1   = "YOUR FILES ARE ENCRYPTED" ascii nocase wide
        $ransom_note2   = "your personal files are encrypted" ascii nocase wide
        $ransom_note3   = "All your files have been encrypted" ascii nocase wide
        $ransom_note4   = "README_FOR_DECRYPT" ascii nocase
        $ransom_note5   = "HOW_TO_RECOVER" ascii nocase
        $ransom_note6   = "DECRYPT_INSTRUCTIONS" ascii nocase
        $btc_demand     = /send.*bitcoin|bitcoin.*send|pay.*btc|btc.*pay/ ascii nocase wide
        $tor_onion      = ".onion" ascii nocase
        $shadow_copy    = "vssadmin" ascii wide nocase
        $delete_shadows = "delete shadows" ascii wide nocase
        $bcdedit        = "bcdedit" ascii wide nocase
        $recoveryoff    = "recoveryenabled no" ascii wide nocase
        $wbadmin        = "wbadmin" ascii wide nocase
    condition:
        any of ($ransom_note*) or
        ($btc_demand and $tor_onion) or
        ($shadow_copy and $delete_shadows) or
        ($bcdedit and $recoveryoff)
}

rule Ransomware_Extension_Appender
{
    meta:
        description = "Detects ransomware-style file extension appending patterns"
        severity = "high"
        category = "ransomware"
    strings:
        $ext_locked     = ".locked" ascii nocase
        $ext_encrypted  = ".encrypted" ascii nocase
        $ext_enc        = ".enc" ascii nocase
        $ext_crypted    = ".crypted" ascii nocase
        $ext_crypt      = ".crypt" ascii nocase
        $mass_rename    = "MoveFileEx" ascii wide
        $encrypt_api    = "CryptEncrypt" ascii wide
        $aes_key        = "AES" ascii wide
        $rsa_key        = "RSA" ascii wide
    condition:
        (2 of ($ext_*)) or
        ($mass_rename and ($encrypt_api or $aes_key) and any of ($ext_*))
}

// ============================================================
// KEYLOGGER PATTERNS
// ============================================================

rule Keylogger_Windows_API
{
    meta:
        description = "Detects Windows keylogging API calls"
        severity = "critical"
        category = "keylogger"
    strings:
        $hook_api1      = "SetWindowsHookEx" ascii wide
        $hook_api2      = "SetWindowsHookExA" ascii wide
        $hook_api3      = "SetWindowsHookExW" ascii wide
        $key_state1     = "GetAsyncKeyState" ascii wide
        $key_state2     = "GetKeyState" ascii wide
        $raw_input      = "RegisterRawInputDevices" ascii wide
        $ll_hook        = { 0D 00 00 00 }   // WH_KEYBOARD_LL = 13
        $log_keys       = /keylog|keystroke|key_log|key.*log/ ascii nocase wide
    condition:
        ($hook_api1 or $hook_api2 or $hook_api3) or
        ($key_state1 and $key_state2) or
        ($raw_input and $log_keys)
}

// ============================================================
// POWERSHELL OBFUSCATION
// ============================================================

rule PowerShell_Encoded_Command
{
    meta:
        description = "Detects PowerShell encoded command execution"
        severity = "high"
        category = "powershell_obfuscation"
    strings:
        $enc1   = "-EncodedCommand" ascii nocase
        $enc2   = "-EnC" ascii nocase
        $enc3   = "-eNc" ascii nocase
        $enc4   = "-Enc" ascii nocase
        $bypass1 = "-ExecutionPolicy bypass" ascii nocase wide
        $bypass2 = "-ExecutionPolicy Bypass" ascii nocase wide
        $bypass3 = "-exec bypass" ascii nocase wide
        $iex1   = "Invoke-Expression" ascii nocase
        $iex2   = "IEX" ascii
        $iex3   = "iex" ascii
        $noprofile = "-NonInteractive" ascii nocase
        $hidden   = "-WindowStyle Hidden" ascii nocase
        $b64run   = /\[Convert\]::FromBase64String\s*\(/ ascii nocase
    condition:
        (any of ($enc*) and any of ($bypass*)) or
        (any of ($enc*) and any of ($iex*)) or
        (any of ($bypass*) and $hidden) or
        ($b64run and any of ($iex*))
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "Detects PowerShell download and execute cradle patterns"
        severity = "high"
        category = "downloader"
    strings:
        $wc1    = "New-Object Net.WebClient" ascii nocase
        $wc2    = "New-Object System.Net.WebClient" ascii nocase
        $dl1    = "DownloadString" ascii nocase
        $dl2    = "DownloadFile" ascii nocase
        $dl3    = "DownloadData" ascii nocase
        $dl4    = "DownloadFileAsync" ascii nocase
        $iwr1   = "Invoke-WebRequest" ascii nocase
        $iwr2   = "curl" ascii nocase
        $irm1   = "Invoke-RestMethod" ascii nocase
        $bitsxfer = "Start-BitsTransfer" ascii nocase
    condition:
        (any of ($wc*) and any of ($dl*)) or
        ($iwr1 and ($dl2 or $dl3)) or
        $bitsxfer
}

// ============================================================
// PROCESS INJECTION
// ============================================================

rule Process_Injection_Classic
{
    meta:
        description = "Detects classic process injection API call sequences"
        severity = "critical"
        category = "process_injection"
    strings:
        $open_proc      = "OpenProcess" ascii wide
        $virtual_alloc  = "VirtualAllocEx" ascii wide
        $write_proc     = "WriteProcessMemory" ascii wide
        $create_thread  = "CreateRemoteThread" ascii wide
        $nt_create_thr  = "NtCreateThreadEx" ascii wide
        $rtl_create_thr = "RtlCreateUserThread" ascii wide
    condition:
        ($open_proc and $virtual_alloc and $write_proc) or
        ($open_proc and $create_thread) or
        ($nt_create_thr and $write_proc)
}

rule Process_Hollowing
{
    meta:
        description = "Detects process hollowing/RunPE technique indicators"
        severity = "critical"
        category = "process_injection"
    strings:
        $create_susp    = "CREATE_SUSPENDED" ascii wide
        $unmap_section1 = "NtUnmapViewOfSection" ascii wide
        $unmap_section2 = "ZwUnmapViewOfSection" ascii wide
        $set_context    = "SetThreadContext" ascii wide
        $resume_thread  = "ResumeThread" ascii wide
        $get_context    = "GetThreadContext" ascii wide
        $virtual_alloc  = "VirtualAllocEx" ascii wide
    condition:
        ($create_susp and $unmap_section1) or
        ($create_susp and $unmap_section2) or
        ($get_context and $set_context and $resume_thread and $virtual_alloc)
}

// ============================================================
// ANTI-ANALYSIS / SANDBOX EVASION
// ============================================================

rule AntiAnalysis_Evasion_Techniques
{
    meta:
        description = "Detects sandbox evasion and anti-analysis techniques"
        severity = "medium"
        category = "anti_analysis"
    strings:
        $is_debugger    = "IsDebuggerPresent" ascii wide
        $check_remote   = "CheckRemoteDebuggerPresent" ascii wide
        $nt_query       = "NtQueryInformationProcess" ascii wide
        $timing_check   = "GetTickCount" ascii wide
        $timing_qpc     = "QueryPerformanceCounter" ascii wide
        $cpuid          = { 0F A2 }  // CPUID instruction
        $vmware_str     = "VMware" ascii nocase wide
        $vbox_str       = "VirtualBox" ascii nocase wide
        $sandbox_str1   = "CUCKOO" ascii nocase
        $sandbox_str2   = "SANDBOX" ascii nocase
        $sleep_check    = "Sleep" ascii wide
        $accel_detect   = "GetSystemTime" ascii wide
        $proc_enum      = "CreateToolhelp32Snapshot" ascii wide
        $debugstr       = "OutputDebugString" ascii wide
    condition:
        (2 of ($is_debugger, $check_remote, $nt_query)) or
        ($vmware_str or $vbox_str or $sandbox_str1 or $sandbox_str2) or
        (3 of ($timing_check, $timing_qpc, $sleep_check, $accel_detect))
}

// ============================================================
// PERSISTENCE MECHANISMS
// ============================================================

rule Persistence_Registry_Run
{
    meta:
        description = "Detects registry run key persistence mechanisms"
        severity = "high"
        category = "persistence"
    strings:
        $run_key1   = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $run_key2   = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase
        $run_key3   = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $reg_set1   = "RegSetValueEx" ascii wide
        $reg_set2   = "RegSetValueExA" ascii wide
        $reg_set3   = "RegSetValueExW" ascii wide
        $reg_open   = "RegOpenKeyEx" ascii wide
    condition:
        any of ($run_key*) and any of ($reg_set*)
}

rule Persistence_Scheduled_Task
{
    meta:
        description = "Detects scheduled task creation for persistence"
        severity = "high"
        category = "persistence"
    strings:
        $schtasks1  = "schtasks" ascii nocase wide
        $schtasks2  = "SchTasks.exe" ascii nocase wide
        $create_sc  = "/create" ascii nocase
        $taskname   = "/tn" ascii nocase
        $run_cmd    = "/tr" ascii nocase
        $at_cmd     = "at.exe" ascii nocase wide
        $icom       = "ITaskService" ascii wide
        $itask      = "ITaskDefinition" ascii wide
    condition:
        ($schtasks1 and $create_sc) or
        ($schtasks2 and $taskname) or
        ($icom and $itask)
}

rule Persistence_Service_Install
{
    meta:
        description = "Detects malicious service installation"
        severity = "high"
        category = "persistence"
    strings:
        $create_svc1    = "CreateService" ascii wide
        $create_svc2    = "CreateServiceA" ascii wide
        $create_svc3    = "CreateServiceW" ascii wide
        $open_scm       = "OpenSCManager" ascii wide
        $sc_cmd         = "sc.exe" ascii nocase wide
        $sc_create      = "sc create" ascii nocase
        $auto_start     = "SERVICE_AUTO_START" ascii wide
        $demand_start   = "SERVICE_DEMAND_START" ascii wide
    condition:
        (any of ($create_svc*) and $open_scm) or
        ($sc_cmd and $sc_create)
}

// ============================================================
// DOWNLOADER/DROPPER
// ============================================================

rule Downloader_HTTP_Drop
{
    meta:
        description = "Detects file download and execute patterns"
        severity = "high"
        category = "downloader"
    strings:
        $url_dl1    = "URLDownloadToFile" ascii wide
        $url_dl2    = "URLDownloadToFileA" ascii wide
        $url_dl3    = "URLDownloadToCacheFile" ascii wide
        $winhttp1   = "WinHttpOpen" ascii wide
        $winhttp2   = "WinHttpSendRequest" ascii wide
        $winhttp3   = "WinHttpReadData" ascii wide
        $shell_exec = "ShellExecute" ascii wide
        $win_exec   = "WinExec" ascii wide
        $create_proc = "CreateProcess" ascii wide
    condition:
        (any of ($url_dl*) and ($shell_exec or $win_exec or $create_proc)) or
        (2 of ($winhttp*) and ($shell_exec or $create_proc))
}

// ============================================================
// REVERSE SHELL / C2 BEACONS
// ============================================================

rule ReverseShell_NetworkSocket
{
    meta:
        description = "Detects reverse shell connection patterns"
        severity = "critical"
        category = "reverse_shell"
    strings:
        $sock_connect   = "WSAConnect" ascii wide
        $sock_create    = "WSASocket" ascii wide
        $cmd_shell      = "cmd.exe" ascii nocase wide
        $bash_shell     = "/bin/bash" ascii
        $sh_shell       = "/bin/sh" ascii
        $sock_redir     = { 2F 62 69 6E 2F 73 68 20 2D 69 }  // /bin/sh -i
        $nc_pipe        = "nc -e" ascii nocase
        $netcat_cmd     = "netcat" ascii nocase
        $back_connect   = /connect.*back|reverse.*shell|shell.*reverse/ ascii nocase
        $dup2_call      = "dup2" ascii
    condition:
        ($sock_connect and $cmd_shell) or
        ($sock_create and ($bash_shell or $sh_shell)) or
        $sock_redir or
        ($nc_pipe and ($bash_shell or $sh_shell)) or
        ($dup2_call and $sock_connect)
}

rule C2_Beacon_Indicators
{
    meta:
        description = "Detects C2 beacon communication patterns"
        severity = "high"
        category = "c2_communication"
    strings:
        $sleep_loop     = "Sleep" ascii wide
        $http_get       = "GET / HTTP" ascii
        $http_post      = "POST / HTTP" ascii
        $user_agent_sus = /User-Agent: Mozilla\/4\.0 \(compatible; MSIE [0-9]/ ascii nocase
        $c2_path1       = "/gate.php" ascii nocase
        $c2_path2       = "/panel/gate" ascii nocase
        $c2_path3       = "/connect.php" ascii nocase
        $c2_path4       = "/bot/" ascii nocase
        $checkin_path   = "/checkin" ascii nocase
        $report_path    = "/report" ascii nocase
    condition:
        ($sleep_loop and any of ($c2_path*)) or
        ($http_get and ($checkin_path or $report_path)) or
        any of ($c2_path*)
}

// ============================================================
// PACKED/OBFUSCATED EXECUTABLES
// ============================================================

rule Executable_Suspicious_Entropy
{
    meta:
        description = "Detects high-entropy sections typical of packed executables"
        severity = "medium"
        category = "packer"
    strings:
        $upx0   = "UPX0" ascii
        $upx1   = "UPX1" ascii
        $upx_sig = { 55 50 58 21 }  // UPX!
        $aspack = ".aspack" ascii nocase
        $mpress = ".MPRESS" ascii
        $nspack = "NsPack" ascii
        $themida = "Themida" ascii
        $vmp    = "VMProtect" ascii
    condition:
        any of them
}

// ============================================================
// MACRO MALWARE
// ============================================================

rule Office_Macro_Suspicious
{
    meta:
        description = "Detects suspicious patterns in Office VBA macros"
        severity = "high"
        category = "macro_malware"
    strings:
        $auto_open1     = "AutoOpen" ascii nocase
        $auto_exec      = "AutoExec" ascii nocase
        $doc_open       = "Document_Open" ascii nocase
        $wb_open        = "Workbook_Open" ascii nocase
        $auto_open2     = "Auto_Open" ascii nocase
        $shell_cmd      = "Shell" ascii
        $wscript_shell  = "WScript.Shell" ascii nocase
        $create_obj     = "CreateObject" ascii nocase
        $ps_cmd         = "powershell" ascii nocase
        $cmd_exe        = "cmd.exe" ascii nocase
        $url_dl         = "URLDownloadToFile" ascii nocase
        $mshta          = "mshta" ascii nocase
        $regsvr32       = "regsvr32" ascii nocase
        $rundll32       = "rundll32" ascii nocase
        $char_decode    = /Chr\s*\(\s*\d+\s*\)/ ascii nocase
    condition:
        any of ($auto_open*, $auto_exec, $doc_open, $wb_open) and
        2 of ($shell_cmd, $wscript_shell, $create_obj, $ps_cmd, $cmd_exe, $url_dl,
              $mshta, $regsvr32, $rundll32)
}
