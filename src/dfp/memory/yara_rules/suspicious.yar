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