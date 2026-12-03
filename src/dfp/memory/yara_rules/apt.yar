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