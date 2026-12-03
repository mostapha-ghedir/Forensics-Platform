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