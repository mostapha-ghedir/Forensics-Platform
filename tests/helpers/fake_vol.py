"""Stand-in for the `vol` command: prints canned JSON shaped like Volatility 3 2.28.2 columns."""

import json
import sys

PSLIST = [
    {
        "PID": 4,
        "PPID": 0,
        "ImageFileName": "System",
        "Threads": 100,
        "Handles": None,
        "SessionId": None,
        "Wow64": False,
        "CreateTime": "2026-01-01T00:00:00+00:00",
        "ExitTime": None,
        "File output": "Disabled",
    },
    {
        "PID": 900,
        "PPID": 4,
        "ImageFileName": "explorer.exe",
        "Threads": 30,
        "Handles": 900,
        "SessionId": 1,
        "Wow64": False,
        "CreateTime": "2026-01-01T00:01:00+00:00",
        "ExitTime": None,
        "File output": "Disabled",
    },
    {
        "PID": 1234,
        "PPID": 900,
        "ImageFileName": "svchost.exe",
        "Threads": 5,
        "Handles": 80,
        "SessionId": 0,
        "Wow64": False,
        "CreateTime": "2026-01-01T00:02:00+00:00",
        "ExitTime": None,
        "File output": "Disabled",
    },
]
CMDLINE = [
    {"PID": 900, "Process": "explorer.exe", "Args": "C:\\Windows\\Explorer.EXE"},
    {
        "PID": 1234,
        "Process": "svchost.exe",
        "Args": '"C:\\Users\\bob\\AppData\\Local\\Temp\\svchost.exe" -k netsvcs',
    },
]
NETSCAN = [
    {
        "Offset": "0xdead0000",
        "Proto": "TCPv4",
        "LocalAddr": "10.0.0.5",
        "LocalPort": 49800,
        "ForeignAddr": "203.0.113.9",
        "ForeignPort": 8443,
        "State": "ESTABLISHED",
        "PID": 1234,
        "Owner": "svchost.exe",
        "Created": "2026-01-01T00:02:30+00:00",
    },
]
HANDLES = [
    {
        "PID": 1234,
        "Process": "svchost.exe",
        "Offset": "0x1",
        "HandleValue": "0x4",
        "Type": "Process",
        "GrantedAccess": "0x1fffff",
        "Name": "lsass.exe Pid 710",
    },
    {
        "PID": 1234,
        "Process": "svchost.exe",
        "Offset": "0x2",
        "HandleValue": "0x8",
        "Type": "File",
        "GrantedAccess": "0x100001",
        "Name": "\\Device\\x",
    },
]
VADINFO = [
    {
        "PID": 1234,
        "Process": "svchost.exe",
        "Offset": "0x10",
        "Start VPN": "0x7ff0",
        "End VPN": "0x7ff1",
        "Tag": "VadS",
        "Protection": "PAGE_EXECUTE_READWRITE",
        "CommitCharge": 2,
        "PrivateMemory": 1,
        "Parent": "0x0",
        "File": "N/A",
        "File output": "Disabled",
    },
    {
        "PID": 1234,
        "Process": "svchost.exe",
        "Offset": "0x11",
        "Start VPN": "0x1000",
        "End VPN": "0x1000",
        "Tag": "VadS",
        "Protection": "PAGE_READONLY",
        "CommitCharge": 1,
        "PrivateMemory": 1,
        "Parent": "0x0",
        "File": "N/A",
        "File output": "Disabled",
    },
]
CANNED = {
    "windows.pslist.PsList": PSLIST,
    "windows.cmdline.CmdLine": CMDLINE,
    "windows.netscan.NetScan": NETSCAN,
    "windows.handles.Handles": HANDLES,
    "windows.vadinfo.VadInfo": VADINFO,
    # Real shape (Vol3 2.28.2, real image): TWO complementary rows for every process (keyed by the
    # virtual and the physical offset, probably). A truly unlinked process has no pslist row.
    "windows.psxview.PsXView": [
        {
            "PID": 4,
            "Name": "System",
            "pslist": "True",
            "psscan": "False",
            "csrss": "False",
            "thrdscan": "True",
        },
        {
            "PID": 4,
            "Name": "System",
            "pslist": "False",
            "psscan": "True",
            "csrss": "False",
            "thrdscan": "False",
        },
        {
            "PID": 1234,
            "Name": "svchost.exe",
            "pslist": "True",
            "psscan": "False",
            "csrss": "True",
            "thrdscan": "True",
        },
        {
            "PID": 1234,
            "Name": "svchost.exe",
            "pslist": "False",
            "psscan": "True",
            "csrss": "False",
            "thrdscan": "False",
        },
        {
            "PID": 7,
            "Name": "hidden.exe",
            "pslist": "False",
            "psscan": "True",
            "csrss": "True",
            "thrdscan": "True",
        },
    ],
}

plugin = next((a for a in sys.argv if a.startswith("windows.")), "")
if plugin not in CANNED:
    print(f"Unsupported plugin in fake vol: {plugin}")
    sys.exit(1)
if "-f" in sys.argv and sys.argv[sys.argv.index("-f") + 1].endswith("broken.raw"):
    print("Unsatisfied requirement plugins.PsList.kernel.layer_name:")
    sys.exit(1)
print(json.dumps(CANNED[plugin]))
