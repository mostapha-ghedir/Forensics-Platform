/*
 * Generic malware patterns - community sourced
 * License: MIT
 * Tags: malware, generic
 */

import "pe"

rule MZ_Header {
    meta:
        description = "MZ header at offset 0 (executable file in memory)"
        author = "community"
        severity = "low"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule UPX_Packed {
    meta:
        description = "UPX packer signature"
        author = "community"
        severity = "medium"
        family = "packer"
    strings:
        $upx0 = "UPX!" ascii wide
        $upx1 = "UPX0" ascii wide
        $upx2 = "UPX1" ascii wide
    condition:
        any of them
}

rule ASProtect_Packed {
    meta:
        description = "ASProtect packer signature"
        author = "community"
        severity = "medium"
        family = "packer"
    strings:
        $asp1 = "ASPR" ascii wide
        $asp2 = "aSPack" ascii wide
    condition:
        any of them
}

rule Themida_Packed {
    meta:
        description = "Themida/WinLicense packer signature"
        author = "community"
        severity = "medium"
        family = "packer"
    strings:
        $them1 = "Themida" ascii wide
        $them2 = "WinLicense" ascii wide
    condition:
        any of them
}

rule VMProtect_Packed {
    meta:
        description = "VMProtect packer signature"
        author = "community"
        severity = "medium"
        family = "packer"
    strings:
        $vmp1 = "VMProtect" ascii wide
    condition:
        $vmp1
}

rule Meterpreter_Stage {
    meta:
        description = "Metasploit Meterpreter stage signature"
        author = "community"
        severity = "critical"
        family = "c2"
        technique = "T1055"
    strings:
        $m1 = "metsrv" ascii wide
        $m2 = "ext_server_" ascii wide
        $m3 = "ReflectiveLoader" ascii wide
    condition:
        any of them
}

rule CobaltStrike_Beacon {
    meta:
        description = "Cobalt Strike Beacon signatures"
        author = "community"
        severity = "critical"
        family = "c2"
        technique = "T1055"
    strings:
        $cs1 = "beacon.x64.dll" ascii wide
        $cs2 = "beacon.x86.dll" ascii wide
        $cs3 = "Cobalt Strike" ascii wide
        $cs4 = "Artifact Kit" ascii wide
    condition:
        any of them
}

rule Shellcode_Exec {
    meta:
        description = "Common shellcode patterns (x64/x86)"
        author = "community"
        severity = "high"
        technique = "T1055"
    strings:
        // x64: mov rax, 0x...; call rax (common in reflective loaders)
        $sc1 = { 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? FF D0 }
        // x64: jmp rsp / call rsp
        $sc2 = { FF E4 }
        $sc3 = { FF D4 }
        // x86: jmp esp / call esp
        $sc4 = { FF E4 }
        $sc5 = { FF D4 }
        // Common syscall stubs
        $sc6 = { 0F 05 }  // syscall (x64)
        $sc7 = { CD 2E }  // int 0x2e (x86)
    condition:
        any of them
}

rule Reflective_DLL_Injection {
    meta:
        description = "Reflective DLL injection indicators"
        author = "dfp"
        severity = "high"
        technique = "T1055.001"
    strings:
        $rd1 = "ReflectiveLoader" ascii wide
        $rd2 = "LoadLibraryR" ascii wide
        $rd3 = "GetProcAddressR" ascii wide
        $rd4 = "VirtualAllocR" ascii wide
    condition:
        any of them
}

rule Process_Hollowing {
    meta:
        description = "Process hollowing indicators"
        author = "dfp"
        severity = "high"
        technique = "T1055.012"
    strings:
        $ph1 = "NtUnmapViewOfSection" ascii wide
        $ph2 = "ZwUnmapViewOfSection" ascii wide
        $ph3 = "CreateProcess" ascii wide
        $ph4 = "WriteProcessMemory" ascii wide
        $ph5 = "SetThreadContext" ascii wide
        $ph6 = "ResumeThread" ascii wide
    condition:
        3 of them
}

rule API_Unhooking {
    meta:
        description = "API unhooking / direct syscall indicators"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $au1 = "syscall" ascii
        $au2 = "sysenter" ascii
        $au3 = "wow64cpu" ascii wide
        $au4 = "ntdll" ascii wide
        $au5 = "GetProcAddress" ascii wide
    condition:
        $au1 and 2 of ($au2,$au3,$au4,$au5)
}

rule Base64_Malware {
    meta:
        description = "Common base64 encoded malware strings"
        author = "community"
        severity = "medium"
    strings:
        $b64_1 = "TVqQAAMAAAAEAAAA"  // MZ header base64
        $b64_2 = "UEsDBBQ"  // ZIP header base64
        $b64_3 = "H4sIAAAA"  // GZIP header base64
    condition:
        any of them
}
/*
 * APT group indicators - community sourced
 * License: MIT
 * Tags: apt, targeted
 */

rule APT28_Sofacy {
    meta:
        description = "APT28 (Sofacy/Fancy Bear) indicators"
        author = "community"
        severity = "critical"
        group = "APT28"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0007/"
    strings:
        $a1 = "X-Agent" ascii wide
        $a2 = "CHOPSTICK" ascii wide
        $a3 = "SOURFACE" ascii wide
        $a4 = "EVILTOSS" ascii wide
        $a5 = "GAMEFISH" ascii wide
    condition:
        any of them
}

rule APT29_CozyBear {
    meta:
        description = "APT29 (Cozy Bear/The Dukes) indicators"
        author = "community"
        severity = "critical"
        group = "APT29"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0016/"
    strings:
        $a1 = "CozyDuke" ascii wide
        $a2 = "MiniDuke" ascii wide
        $a3 = "HAMMERTOSS" ascii wide
        $a4 = "WELLMESS" ascii wide
        $a5 = "SUNBURST" ascii wide
    condition:
        any of them
}

rule Lazarus_Group {
    meta:
        description = "Lazarus Group (APT38) indicators"
        author = "community"
        severity = "critical"
        group = "Lazarus"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0032/"
    strings:
        $l1 = "BLINDINGCAN" ascii wide
        $l2 = "COPPERHEDGE" ascii wide
        $l3 = "TAINTEDSCRIBE" ascii wide
        $l4 = "WANNACRY" ascii wide
        $l5 = "LAZARUS" ascii wide
    condition:
        any of them
}

rule Equation_Group {
    meta:
        description = "Equation Group indicators"
        author = "community"
        severity = "critical"
        group = "Equation"
        technique = "T1055"
    strings:
        $eq1 = "GRAYFISH" ascii wide
        $eq2 = "EQUATIONDRUG" ascii wide
        $eq3 = "DOUBLEFANTASY" ascii wide
        $eq4 = "FANNY" ascii wide
    condition:
        any of them
}

rule Turla_Group {
    meta:
        description = "Turla (Venomous Bear) indicators"
        author = "community"
        severity = "critical"
        group = "Turla"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0010/"
    strings:
        $t1 = "Carbon" ascii wide
        $t2 = "Kazuar" ascii wide
        $t3 = "ComRAT" ascii wide
        $t4 = "Snake" ascii wide
    condition:
        any of them
}

rule APT10_MenuPass {
    meta:
        description = "APT10 (MenuPass/Stone Panda) indicators"
        author = "community"
        severity = "critical"
        group = "APT10"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0045/"
    strings:
        $a1 = "PlugX" ascii wide
        $a2 = "Poison Ivy" ascii wide
        $a3 = "RedLeaves" ascii wide
    condition:
        any of them
}

rule FIN7_Carbanak {
    meta:
        description = "FIN7 (Carbanak) indicators"
        author = "community"
        severity = "critical"
        group = "FIN7"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0046/"
    strings:
        $f1 = "Carbanak" ascii wide
        $f2 = "BATELEUR" ascii wide
        $f3 = "GRIFFON" ascii wide
        $f4 = "SQLRat" ascii wide
    condition:
        any of them
}

rule APT41_WickedPanda {
    meta:
        description = "APT41 (Wicked Panda) indicators"
        author = "community"
        severity = "critical"
        group = "APT41"
        technique = "T1055"
        references = "https://attack.mitre.org/groups/G0096/"
    strings:
        $a1 = "ShadowPad" ascii wide
        $a2 = "PlugX" ascii wide
        $a3 = "Royaal" ascii wide
    condition:
        any of them
}
/*
 * Suspicious behavioral patterns - dfp sourced
 * License: MIT
 * Tags: suspicious, behavioral
 */

rule Reflective_Loader_Pattern {
    meta:
        description = "Reflective DLL loader pattern (Stephen Fewer's)"
        author = "dfp"
        severity = "high"
        technique = "T1055.001"
    strings:
        $rl1 = { 4C 8B DC 49 89 5B 08 49 89 6B 10 49 89 73 18 57 41 56 41 57 48 83 EC 70 }
        $rl2 = "ReflectiveLoader" ascii
        $rl3 = "LoadLibraryR" ascii
    condition:
        any of them
}

rule Process_Injection_APIs {
    meta:
        description = "Common process injection API sequences"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $pi1 = "OpenProcess" ascii wide
        $pi2 = "VirtualAllocEx" ascii wide
        $pi3 = "WriteProcessMemory" ascii wide
        $pi4 = "CreateRemoteThread" ascii wide
        $pi5 = "QueueUserAPC" ascii wide
        $pi6 = "SetThreadContext" ascii wide
        $pi7 = "NtCreateThreadEx" ascii wide
    condition:
        4 of them
}

rule Thread_Execution_Hijack {
    meta:
        description = "Thread execution hijacking (SetThreadContext + ResumeThread)"
        author = "dfp"
        severity = "high"
        technique = "T1055.003"
    strings:
        $teh1 = "GetThreadContext" ascii wide
        $teh2 = "SetThreadContext" ascii wide
        $teh3 = "SuspendThread" ascii wide
        $teh4 = "ResumeThread" ascii wide
    condition:
        all of them
}

rule APC_Injection {
    meta:
        description = "Asynchronous Procedure Call injection"
        author = "dfp"
        severity = "high"
        technique = "T1055.004"
    strings:
        $apc1 = "QueueUserAPC" ascii wide
        $apc2 = "NtQueueApcThread" ascii wide
        $apc3 = "NtQueueApcThreadEx" ascii wide
    condition:
        any of them
}

rule Early_Bird_Injection {
    meta:
        description = "Early Bird APC injection (suspended process + APC)"
        author = "dfp"
        severity = "high"
        technique = "T1055.004"
    strings:
        $eb1 = "CREATE_SUSPENDED" ascii wide
        $eb2 = "QueueUserAPC" ascii wide
        $eb3 = "ResumeThread" ascii wide
    condition:
        all of them
}

rule Atom_Bombing {
    meta:
        description = "Atom bombing injection technique"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $ab1 = "GlobalAddAtom" ascii wide
        $ab2 = "GlobalGetAtomName" ascii wide
        $ab3 = "QueueUserAPC" ascii wide
        $ab4 = "NtQueueApcThread" ascii wide
    condition:
        all of them
}

rule Process_Doppelganging {
    meta:
        description = "Process doppelganging (transacted file + section)"
        author = "dfp"
        severity = "high"
        technique = "T1055.013"
    strings:
        $pd1 = "CreateTransaction" ascii wide
        $pd2 = "CreateFileTransacted" ascii wide
        $pd3 = "NtCreateSection" ascii wide
        $pd4 = "NtCreateProcessEx" ascii wide
    condition:
        all of them
}

rule Process_Ghosting {
    meta:
        description = "Process ghosting (delete pending + section)"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $pg1 = "FILE_DELETE_ON_CLOSE" ascii wide
        $pg2 = "NtCreateSection" ascii wide
        $pg3 = "NtCreateProcessEx" ascii wide
    condition:
        all of them
}

rule Heaven_s_Gate {
    meta:
        description = "Heaven's Gate (x86->x64 transition)"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $hg1 = { 33 C0 8E D0 }  // mov ax, ss; mov ss, ax (far jump prep)
        $hg2 = "wow64cpu" ascii wide
        $hg3 = "wow64" ascii wide
        $hg4 = { 6A 2B }  // push 0x2B (64-bit code segment)
    condition:
        any of them
}

rule Direct_Syscall {
    meta:
        description = "Direct syscall usage (bypassing ntdll)"
        author = "dfp"
        severity = "high"
        technique = "T1055"
    strings:
        $ds1 = { 0F 05 }  // syscall instruction
        $ds2 = { CD 2E }  // int 0x2e
        $ds3 = "syscall" ascii
        $ds4 = "sysenter" ascii
    condition:
        $ds1 or $ds2
}

rule ETW_Patching {
    meta:
        description = "ETW patching (disable event tracing)"
        author = "dfp"
        severity = "high"
        technique = "T1562.002"
    strings:
        $etw1 = "EtwEventWrite" ascii wide
        $etw2 = "NtTraceEvent" ascii wide
        $etw3 = "EtwRegisterTraceGuids" ascii wide
    condition:
        any of them
}

rule AMSI_Bypass {
    meta:
        description = "AMSI bypass patterns"
        author = "dfp"
        severity = "high"
        technique = "T1562.001"
    strings:
        $amsi1 = "AmsiScanBuffer" ascii wide
        $amsi2 = "AmsiOpenSession" ascii wide
        $amsi3 = "AmsiCloseSession" ascii wide
        $amsi4 = "amsi.dll" ascii wide
    condition:
        any of them
}

rule WDigest_Credential_Theft {
    meta:
        description = "WDigest credential theft (sekurlsa::wdigest)"
        author = "dfp"
        severity = "critical"
        technique = "T1003.001"
    strings:
        $wd1 = "wdigest.dll" ascii wide
        $wd2 = "LsaLogonUser" ascii wide
        $wd3 = "LsaRegisterLogonProcess" ascii wide
    condition:
        any of them
}

rule DCSync_Pattern {
    meta:
        description = "DCSync attack pattern (DRSUAPI)"
        author = "dfp"
        severity = "critical"
        technique = "T1003.006"
    strings:
        $dc1 = "DsGetNCChanges" ascii wide
        $dc2 = "DRSUAPI" ascii wide
        $dc3 = "ReplicateDirectoryChanges" ascii wide
    condition:
        any of them
}

rule Kerberos_Delegation {
    meta:
        description = "Kerberos constrained/unconstrained delegation abuse"
        author = "dfp"
        severity = "high"
        technique = "T1550.003"
    strings:
        $kd1 = "TrustedToAuthForDelegation" ascii wide
        $kd2 = "msDS-AllowedToDelegateTo" ascii wide
        $kd3 = "Kerberos" ascii wide
    condition:
        any of them
}

rule Silver_Ticket {
    meta:
        description = "Silver ticket forgery indicators"
        author = "dfp"
        severity = "critical"
        technique = "T1550.003"
    strings:
        $st1 = "krbtgt" ascii wide
        $st2 = "servicePrincipalName" ascii wide
        $st3 = "rc4_hmac" ascii wide
    condition:
        any of them
}

rule Golden_Ticket {
    meta:
        description = "Golden ticket forgery indicators"
        author = "dfp"
        severity = "critical"
        technique = "T1550.002"
    strings:
        $gt1 = "krbtgt" ascii wide
        $gt2 = "rc4_hmac" ascii wide
        $gt3 = "aes256_cts_hmac_sha1_96" ascii wide
        $gt4 = "S-1-5-18" ascii wide
    condition:
        any of them
}
/*
 * Web shell patterns - community sourced
 * License: MIT
 * Tags: webshell, persistence
 */

rule PHP_Webshell_Generic {
    meta:
        description = "Generic PHP web shell patterns"
        author = "community"
        severity = "high"
        technique = "T1505.003"
    strings:
        $ws1 = "eval(" ascii
        $ws2 = "exec(" ascii
        $ws3 = "shell_exec(" ascii
        $ws4 = "system(" ascii
        $ws5 = "passthru(" ascii
        $ws6 = "proc_open(" ascii
        $ws7 = "popen(" ascii
        $ws8 = "assert(" ascii
        $ws9 = "preg_replace(" ascii
        $ws10 = "create_function(" ascii
        $ws11 = "base64_decode(" ascii
        $ws12 = "gzinflate(" ascii
        $ws13 = "str_rot13(" ascii
    condition:
        3 of them
}

rule PHP_Webshell_Common {
    meta:
        description = "Common PHP web shell signatures"
        author = "community"
        severity = "high"
        technique = "T1505.003"
    strings:
        $ws1 = "c99shell" ascii wide
        $ws2 = "r57shell" ascii wide
        $ws3 = "b374k" ascii wide
        $ws4 = "wso" ascii wide
        $ws5 = "web shell" ascii wide
        $ws6 = "FilesMan" ascii wide
        $ws7 = "PHP Shell" ascii wide
        $ws8 = "Simple Shell" ascii wide
    condition:
        any of them
}

rule ASP_Webshell {
    meta:
        description = "ASP/ASP.NET web shell patterns"
        author = "community"
        severity = "high"
        technique = "T1505.003"
    strings:
        $ws1 = "eval(" ascii
        $ws2 = "execute(" ascii
        $ws3 = "WScript.Shell" ascii wide
        $ws4 = "Shell.Application" ascii wide
        $ws5 = "ADODB.Stream" ascii wide
        $ws6 = "cmd.exe" ascii wide
        $ws7 = "powershell" ascii wide
    condition:
        3 of them
}

rule JSP_Webshell {
    meta:
        description = "JSP web shell patterns"
        author = "community"
        severity = "high"
        technique = "T1505.003"
    strings:
        $ws1 = "Runtime.getRuntime().exec" ascii
        $ws2 = "ProcessBuilder" ascii
        $ws3 = "cmd.exe" ascii wide
        $ws4 = "/bin/bash" ascii wide
        $ws5 = "getParameter" ascii
    condition:
        2 of them
}

rule CGI_Webshell {
    meta:
        description = "CGI/Perl/Python web shell patterns"
        author = "community"
        severity = "high"
        technique = "T1505.003"
    strings:
        $ws1 = "system(" ascii
        $ws2 = "exec(" ascii
        $ws3 = "subprocess" ascii
        $ws4 = "os.popen" ascii
        $ws5 = "commands.getstatusoutput" ascii
    condition:
        2 of them
}

rule Chunked_Encoding_Bypass {
    meta:
        description = "Chunked encoding WAF bypass for web shells"
        author = "community"
        severity = "medium"
        technique = "T1505.003"
    strings:
        $ce1 = "Transfer-Encoding: chunked" ascii
    condition:
        $ce1
}
/*
 * Ransomware patterns - community sourced
 * License: MIT
 * Tags: ransomware, impact
 */

rule WannaCry {
    meta:
        description = "WannaCry ransomware indicators"
        author = "community"
        severity = "critical"
        family = "WannaCry"
        technique = "T1486"
    strings:
        $wc1 = "WanaCrypt0r" ascii wide
        $wc2 = "WanaDecryptor" ascii wide
        $wc3 = "@WanaDecryptor@" ascii wide
        $wc4 = "tasksche.exe" ascii wide
        $wc5 = "mssecsvc.exe" ascii wide
    condition:
        any of them
}

rule Petya_NotPetya {
    meta:
        description = "Petya/NotPetya ransomware indicators"
        author = "community"
        severity = "critical"
        family = "Petya"
        technique = "T1486"
    strings:
        $pt1 = "CHKDSK" ascii wide
        $pt2 = "Repairing file system" ascii wide
        $pt3 = "Petya" ascii wide
        $pt4 = "NotPetya" ascii wide
        $pt5 = "GoldenEye" ascii wide
    condition:
        any of them
}

rule LockBit {
    meta:
        description = "LockBit ransomware indicators"
        author = "community"
        severity = "critical"
        family = "LockBit"
        technique = "T1486"
    strings:
        $lb1 = "LockBit" ascii wide
        $lb2 = "lockbit" ascii wide
        $lb3 = "Restore-My-Files.txt" ascii wide
        $lb4 = "LOCKBIT" ascii wide
    condition:
        any of them
}

rule BlackCat_ALPHV {
    meta:
        description = "BlackCat/ALPHV ransomware indicators"
        author = "community"
        severity = "critical"
        family = "BlackCat"
        technique = "T1486"
    strings:
        $bc1 = "ALPHV" ascii wide
        $bc2 = "BlackCat" ascii wide
        $bc3 = "sphynx" ascii wide
    condition:
        any of them
}

rule Conti {
    meta:
        description = "Conti ransomware indicators"
        author = "community"
        severity = "critical"
        family = "Conti"
        technique = "T1486"
    strings:
        $co1 = "Conti" ascii wide
        $co2 = "CONTI" ascii wide
        $co3 = "readme.txt" ascii wide
    condition:
        any of them
}

rule Ryuk {
    meta:
        description = "Ryuk ransomware indicators"
        author = "community"
        severity = "critical"
        family = "Ryuk"
        technique = "T1486"
    strings:
        $ry1 = "Ryuk" ascii wide
        $ry2 = "RYUK" ascii wide
        $ry3 = "RyukReadMe.txt" ascii wide
    condition:
        any of them
}

rule REvil_Sodinokibi {
    meta:
        description = "REvil/Sodinokibi ransomware indicators"
        author = "community"
        severity = "critical"
        family = "REvil"
        technique = "T1486"
    strings:
        $rv1 = "Sodinokibi" ascii wide
        $rv2 = "REvil" ascii wide
        $rv3 = "sodin" ascii wide
    condition:
        any of them
}

rule Generic_Ransomware_Behavior {
    meta:
        description = "Generic ransomware behavioral patterns"
        author = "dfp"
        severity = "high"
        technique = "T1486"
    strings:
        $gr1 = "encrypt" ascii wide
        $gr2 = "decrypt" ascii wide
        $gr3 = ".encrypted" ascii wide
        $gr4 = ".locked" ascii wide
        $gr5 = ".crypto" ascii wide
        $gr6 = "ransom" ascii wide
        $gr7 = "bitcoin" ascii wide
        $gr8 = "wallet" ascii wide
        $gr9 = "payment" ascii wide
        $gr10 = "README" ascii wide
        $gr11 = "HOW TO" ascii wide
        $gr12 = "RECOVER" ascii wide
        $gr13 = "DECRYPT" ascii wide
    condition:
        4 of them
}

rule Crypto_API_Usage {
    meta:
        description = "Cryptographic API usage typical of ransomware"
        author = "dfp"
        severity = "medium"
        technique = "T1486"
    strings:
        $ca1 = "CryptEncrypt" ascii wide
        $ca2 = "CryptDecrypt" ascii wide
        $ca3 = "BCryptEncrypt" ascii wide
        $ca4 = "BCryptDecrypt" ascii wide
        $ca5 = "AES" ascii wide
        $ca6 = "RSA" ascii wide
        $ca7 = "CryptoAPI" ascii wide
        $ca8 = "CNG" ascii wide
    condition:
        3 of them
}

rule File_Enumeration_Mass {
    meta:
        description = "Mass file enumeration (FindFirstFile/FindNextFile loops)"
        author = "dfp"
        severity = "medium"
        technique = "T1083"
    strings:
        $fe1 = "FindFirstFile" ascii wide
        $fe2 = "FindNextFile" ascii wide
        $fe3 = "FindClose" ascii wide
    condition:
        all of them
}

rule Volume_Shadow_Copy_Deletion {
    meta:
        description = "Volume shadow copy deletion (vssadmin/wmic)"
        author = "dfp"
        severity = "high"
        technique = "T1490"
    strings:
        $vsc1 = "vssadmin" ascii wide
        $vsc2 = "delete shadows" ascii wide
        $vsc3 = "wmic shadowcopy delete" ascii wide
        $vsc4 = "wbadmin delete catalog" ascii wide
        $vsc5 = "bcdedit" ascii wide
        $vsc6 = "recoveryenabled No" ascii wide
    condition:
        any of them
}

rule Ransomware_Note_Drop {
    meta:
        description = "Ransomware note dropping patterns"
        author = "dfp"
        severity = "high"
        technique = "T1486"
    strings:
        $rn1 = "README" ascii wide
        $rn2 = "HOW TO" ascii wide
        $rn3 = "DECRYPT" ascii wide
        $rn4 = "RECOVER" ascii wide
        $rn5 = "CONTACT" ascii wide
        $rn6 = "EMAIL" ascii wide
        $rn7 = "TOR" ascii wide
        $rn8 = "ONION" ascii wide
    condition:
        3 of them
}
