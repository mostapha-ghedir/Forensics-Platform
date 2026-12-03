"""Mappers fed with rows shaped like REAL Volatility 3 (2.28.2) output.

Column names below are copied from the plugin sources (TreeGrid definitions), not guessed.
Each test pins a bug found on a real run: columns that did not exist, or rows dropped for lack
of a PID although the plugin works on registry hives.
"""

from dfp.core.schema import build_table
from dfp.memory.extractors import vol3_mapping as mp


def _table(kind, rows):
    return build_table(
        kind, rows, evidence_key="k", extractor_id="t", extractor_version="0", run_id="r"
    )


def test_shimcache_uses_the_real_column_names():
    rows = mp.map_shimcache(
        [
            {
                "Order": 3,
                "Last Modified": "2019-08-01T10:00:00+00:00",
                "Last Update": "N/A",
                "Exec Flag": True,
                "File Size": 4096,
                "File Path": "C:\\Users\\x\\AppData\\Local\\Temp\\a.exe",
            }
        ]
    )
    assert rows[0]["path"].endswith("a.exe") and rows[0]["executed"] is True
    assert _table("shimcache", rows).num_rows == 1


def test_shimcache_bad_timestamp_does_not_fail_the_extractor():
    rows = mp.map_shimcache([{"File Path": "C:\\a.exe", "Last Modified": "garbage"}])
    assert rows[0]["last_modified"] is None
    _table("shimcache", rows)


def test_privileges_attributes_are_text_and_enabled_is_derived():
    rows = mp.map_privileges(
        [
            {"PID": 4, "Privilege": "SeDebugPrivilege", "Attributes": "Present,Enabled,Default"},
            {"PID": 4, "Privilege": "SeShutdownPrivilege", "Attributes": "Present"},
        ]
    )
    assert [r["is_enabled"] for r in rows] == [True, False]
    assert rows[0]["attributes"] == 0x3


def test_registry_rows_without_pid_are_kept_and_owned_by_system():
    rows = mp.map_registry_keys(
        [
            {
                "Hive Offset": 1,
                "Type": "REG_SZ",
                "Key": "\\??\\C:\\Users\\x\\ntuser.dat\\Software\\Microsoft\\Windows\\"
                "CurrentVersion\\Run",
                "Name": "Updater",
                "Data": "C:\\Users\\x\\AppData\\Local\\Temp\\u.exe",
            },
            {"Type": "Key", "Key": "SOFTWARE\\X", "Name": "Sub"},  # structure row: skipped
        ]
    )
    assert len(rows) == 1 and rows[0]["owner_pid"] == 4 and rows[0]["key_type"] == "Run"


def test_userassist_value_rows_are_kept_without_pid():
    rows = mp.map_userassist(
        [
            {"Type": "Key", "Name": "Count"},
            {
                "Type": "REG_BINARY",
                "Name": "C:\\Windows\\notepad.exe",
                "Count": 3,
                "Focus Count": 1,
                "Time Focused": "0:00:05.500000",
                "Last Updated": "2019-08-01T10:00:00+00:00",
            },
        ]
    )
    assert len(rows) == 1 and rows[0]["run_count"] == 3 and rows[0]["focus_time_ms"] == 5500
    _table("userassist", rows)


def test_scheduled_tasks_use_the_real_columns():
    rows = mp.map_scheduled_tasks(
        [
            {
                "Task Name": "\\Evil",
                "Enabled": True,
                "Action": "powershell.exe",
                "Action Arguments": "-enc AAAA",
                "Key Name": "{GUID}",
            }
        ]
    )
    assert rows[0]["command"] == "powershell.exe -enc AAAA" and rows[0]["enabled"] is True


def test_ssdt_flags_only_entries_outside_kernel_images():
    rows = mp.map_ssdt(
        [
            {"Index": 0, "Address": 0xF800, "Module": "ntoskrnl.exe", "Symbol": "NtAcceptConnect"},
            {"Index": 1, "Address": 0xF900, "Module": "win32k.sys", "Symbol": "NtGdiX"},
            {"Index": 2, "Address": 0xFA00, "Module": "evil.sys", "Symbol": "NtOpenProcess"},
        ]
    )
    assert [r["is_hooked"] for r in rows] == [False, False, True]


def test_callbacks_timers_unloaded_modules_and_drivers_use_real_columns():
    cb = mp.map_callbacks(
        [{"Type": "PsSetCreateProcessNotifyRoutine", "Callback": 0xF8, "Module": "x.sys"}]
    )
    assert cb[0]["callback_addr"] == 0xF8 and cb[0]["module_name"] == "x.sys"
    tm = mp.map_timers(
        [{"Offset": 1, "DueTime": "5", "Period(ms)": 100, "Routine": 0xAA, "Module": "y.sys"}]
    )
    assert tm[0]["period"] == 100 and tm[0]["dpc_routine"] == 0xAA
    um = mp.map_modules(
        [{"Name": "old.sys", "StartAddress": 0x1000, "EndAddress": 0x1FFF, "Time": "N/A"}],
        is_unloaded=True,
    )
    assert um[0]["base_addr"] == 0x1000 and um[0]["size"] == 0xFFF
    dr = mp.map_kernel_drivers(
        [{"Offset": 1, "Start": 0x2000, "Size": 0x100, "Service Key": "svc", "Driver Name": "d"}]
    )
    assert dr[0]["service_name"] == "svc" and dr[0]["end_addr"] == 0x2100


def test_suspicious_threads_use_the_real_columns():
    rows = mp.map_suspicious_threads(
        [{"PID": 5, "TID": 6, "Address": 0x7FF0, "VAD Path": "N/A", "Note": "unbacked"}]
    )
    assert rows[0]["start_address"] == 0x7FF0 and rows[0]["note"] == "unbacked"
