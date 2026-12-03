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