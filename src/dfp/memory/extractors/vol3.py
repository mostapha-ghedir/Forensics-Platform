"""Volatility 3 extractors (one per artifact type, so a failure in one does not lose the others).

When the scheduler can supply a `process` artifact via ExtractionRequest.artifacts (manifest
requires.artifacts), these extractors reuse it instead of re-running windows.pslist.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

import pyarrow as pa

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.memory.extractors import vol3_mapping as mp
from dfp.memory.extractors.vol3_runner import Vol3Error, run_plugin

# Bundled, conservative rules (see yara_rules/README.md). Override with DFP_YARA_RULES.
DEFAULT_YARA_RULES = Path(__file__).resolve().parent.parent / "yara_rules" / "default.yar"


class _Base:
    manifest: PluginManifest

    def _vol(self, request: ExtractionRequest, plugin: str, *extra: str) -> list[dict]:
        return run_plugin(
            request.evidence.path,
            plugin,
            out_dir=request.out_dir,
            timeout=float(request.params.get("plugin_timeout", 3600)),
            extra_args=tuple(extra),
        )

    def _table(self, kind: str, rows, request: ExtractionRequest, ids=None):
        return build_table(
            kind,
            rows,
            evidence_key=request.evidence.cache_key,
            extractor_id=self.manifest.id,
            extractor_version=self.manifest.version,
            run_id=request.run_id,
            process_ids=ids,
        )

    def _processes(self, request: ExtractionRequest):
        supplied = request.artifacts.get("process")
        if isinstance(supplied, pa.Table) and supplied.num_rows >= 0:
            return supplied
        pslist = self._vol(request, "windows.pslist.PsList")
        try:
            cmdline = self._vol(request, "windows.cmdline.CmdLine")
        except Vol3Error:
            cmdline = []  # command lines are an enrichment; pslist alone is still useful
        table = self._table("process", mp.map_processes(pslist, cmdline), request)
        return table

    @staticmethod
    def _pid_index(procs) -> dict[int, str]:
        pids = procs.column("pid").to_pylist()
        eids = procs.column("entity_id").to_pylist()
        ct_col = procs.column("create_time")
        if pa.types.is_timestamp(ct_col.type):
            ct_col = ct_col.cast(pa.string())
        cts = ct_col.to_pylist()
        pairs = sorted(
            zip(pids, eids, cts, strict=True),
            key=lambda p: (p[2] is not None, p[2]),
        )
        return {pid: eid for pid, eid, _ in pairs}  # latest process wins on PID reuse


class Vol3Processes(_Base):
    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        yield ExtractionResult("process", self._processes(request))


class Vol3Network(_Base):
    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_connections(self._vol(request, "windows.netscan.NetScan"))
        yield ExtractionResult("connection", self._table("connection", rows, request, ids))


class Vol3Handles(_Base):
    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        types = tuple(request.params.get("types", ("Process",)))
        rows = mp.map_handles(self._vol(request, "windows.handles.Handles"), types=types)
        yield ExtractionResult("handle", self._table("handle", rows, request, ids))


class Vol3Regions(_Base):
    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        only_exec = bool(request.params.get("executable_only", True))
        vad = self._vol(request, "windows.vadinfo.VadInfo")
        rows = mp.map_regions(vad, executable_only=only_exec)
        yield ExtractionResult("memory_region", self._table("memory_region", rows, request, ids))


class Vol3YaraScan(_Base):
    """Deep tier. Needs YARA rules: params['yara_file'] or env DFP_YARA_RULES."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        rules = (
            request.params.get("yara_file")
            or os.environ.get("DFP_YARA_RULES")
            or (str(DEFAULT_YARA_RULES) if DEFAULT_YARA_RULES.is_file() else None)
        )
        if not rules:
            # Not an error: without rules there is nothing to scan with. Reported as "skipped".
            raise ExtractorSkipped(
                "no YARA rules configured (params.yara_file, DFP_YARA_RULES, or the bundled "
                "default rules file is missing)"
            )
        ids = self._pid_index(self._processes(request))
        hits = self._vol(request, "windows.vadyarascan.VadYaraScan", "--yara-file", str(rules))
        yield ExtractionResult(
            "scan_hit", self._table("scan_hit", mp.map_scan_hits(hits), request, ids)
        )


class Vol3Malfind(_Base):
    """Deep tier: malfind flags injected/suspicious VADs (Vol3 2.28.2)."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_malfind(self._vol(request, "windows.malfind.Malfind"))
        yield ExtractionResult("malfind_hit", self._table("malfind_hit", rows, request, ids))


class Vol3HollowProcesses(_Base):
    """Deep tier: hollowprocesses indicators (Vol3 2.28.2). UNVERIFIED columns."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_hollowprocesses(self._vol(request, "windows.hollowprocesses.HollowProcesses"))
        yield ExtractionResult("hollow_process", self._table("hollow_process", rows, request, ids))


class Vol3SuspiciousThreads(_Base):
    """Deep tier: suspicious thread start addresses (Vol3 2.28.2). UNVERIFIED columns."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_suspicious_threads(
            self._vol(request, "windows.suspicious_threads.SuspiciousThreads")
        )
        yield ExtractionResult(
            "suspicious_thread", self._table("suspicious_thread", rows, request, ids)
        )


class Vol3PsxView(_Base):
    """Deep tier: cross-view hidden process indicators (Vol3 2.28.2). UNVERIFIED columns."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_psxview(self._vol(request, "windows.psxview.PsXView"))
        yield ExtractionResult(
            "process_visibility", self._table("process_visibility", rows, request, ids)
        )


class Vol3ProcessGhosting(_Base):
    """Deep tier: process ghosting indicators (Vol3 2.28.2). UNVERIFIED columns."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_processghosting(self._vol(request, "windows.processghosting.ProcessGhosting"))
        yield ExtractionResult("ghost_process", self._table("ghost_process", rows, request, ids))


class Vol3RegistryKeys(_Base):
    """Registry keys from printkey plugin (autostart/persistence locations)."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        # Printkey scans registry hives; we filter in the signal SQL
        rows = mp.map_registry_keys(self._vol(request, "windows.registry.printkey.PrintKey"))
        yield ExtractionResult("registry_key", self._table("registry_key", rows, request, ids))


class Vol3ScheduledTasks(_Base):
    """Scheduled tasks from registry/scheduled_tasks plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_scheduled_tasks(
            self._vol(request, "windows.registry.scheduled_tasks.ScheduledTasks")
        )
        yield ExtractionResult("scheduled_task", self._table("scheduled_task", rows, request, ids))


class Vol3Services(_Base):
    """Windows services (svcscan): name, binary path, hosting service DLL, state."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_services(self._vol(request, "windows.svcscan.SvcScan"))
        yield ExtractionResult("service", self._table("service", rows, request, ids))


class Vol3LoadedModules(_Base):
    """DLLs mapped into each process (dlllist)."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_loaded_modules(self._vol(request, "windows.dlllist.DllList"))
        yield ExtractionResult("loaded_module", self._table("loaded_module", rows, request, ids))


class Vol3KernelDrivers(_Base):
    """Kernel drivers from driverscan and driverirp plugins."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        drivers = mp.map_kernel_drivers(self._vol(request, "windows.driverscan.DriverScan"))
        # Enrich with IRP handlers
        try:
            irp_data = self._vol(request, "windows.driverirp.DriverIrp")
            irp_map = mp.map_driver_irp(irp_data)
            for d in drivers:
                if d["driver_name"] in irp_map:
                    d["irp_handlers"] = "; ".join(irp_map[d["driver_name"]])
        except Vol3Error:
            pass  # IRP enrichment is optional
        yield ExtractionResult("kernel_driver", self._table("kernel_driver", drivers, request, ids))


class Vol3DriverModule(_Base):
    """Kernel drivers from drivermodule plugin (alternative enumeration)."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_drivermodule(self._vol(request, "windows.drivermodule.DriverModule"))
        yield ExtractionResult("kernel_driver", self._table("kernel_driver", rows, request, ids))


class Vol3Ssdt(_Base):
    """SSDT hooks from ssdt plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        # SSDT is kernel-global: owned by the real System process (pid 4) so signals can JOIN it
        ids = self._pid_index(self._processes(request))
        rows = mp.map_ssdt(self._vol(request, "windows.ssdt.SSDT"))
        yield ExtractionResult("ssdt_hook", self._table("ssdt_hook", rows, request, ids))


class Vol3Callbacks(_Base):
    """System callbacks from callbacks plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        # Callbacks are kernel-global: owned by the real System process (pid 4)
        ids = self._pid_index(self._processes(request))
        rows = mp.map_callbacks(self._vol(request, "windows.callbacks.Callbacks"))
        yield ExtractionResult(
            "system_callback", self._table("system_callback", rows, request, ids)
        )


class Vol3Modules(_Base):
    """Loaded kernel modules from modules plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_modules(self._vol(request, "windows.modules.Modules"))
        yield ExtractionResult("kernel_module", self._table("kernel_module", rows, request, ids))


class Vol3ModScan(_Base):
    """Kernel modules from modscan plugin (scans pool for module objects)."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_modules(self._vol(request, "windows.modscan.ModScan"))
        yield ExtractionResult("kernel_module", self._table("kernel_module", rows, request, ids))


class Vol3UnloadedModules(_Base):
    """Unloaded kernel modules from unloadedmodules plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_modules(
            self._vol(request, "windows.unloadedmodules.UnloadedModules"), is_unloaded=True
        )
        yield ExtractionResult("kernel_module", self._table("kernel_module", rows, request, ids))


class Vol3UserAssist(_Base):
    """UserAssist entries from registry/userassist plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_userassist(self._vol(request, "windows.registry.userassist.UserAssist"))
        yield ExtractionResult("userassist", self._table("userassist", rows, request, ids))


class Vol3ShimCache(_Base):
    """ShimCache entries from shimcachemem plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        # ShimCache is system-wide: owned by the real System process (pid 4).
        # The plugin class is `ShimcacheMem` (lower-case c); `ShimCacheMem` made Volatility exit 2.
        ids = self._pid_index(self._processes(request))
        rows = mp.map_shimcache(self._vol(request, "windows.shimcachemem.ShimcacheMem"))
        yield ExtractionResult("shimcache", self._table("shimcache", rows, request, ids))


class Vol3Envars(_Base):
    """Environment variables from envars plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_envars(self._vol(request, "windows.envars.Envars"))
        yield ExtractionResult("envars", self._table("envars", rows, request, ids))


class Vol3Privileges(_Base):
    """Process privileges from privileges plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_privileges(self._vol(request, "windows.privileges.Privs"))
        yield ExtractionResult(
            "process_privileges", self._table("process_privileges", rows, request, ids)
        )


class Vol3Timers(_Base):
    """Kernel timers from timers plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        # Timers are kernel-global: owned by the real System process (pid 4)
        ids = self._pid_index(self._processes(request))
        rows = mp.map_timers(self._vol(request, "windows.timers.Timers"))
        yield ExtractionResult("kernel_timer", self._table("kernel_timer", rows, request, ids))


class Vol3Consoles(_Base):
    """Console history from windows.consoles.Consoles plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_consoles(self._vol(request, "windows.consoles.Consoles"))
        if rows:
            yield ExtractionResult(
                "console_history", self._table("console_history", rows, request, ids)
            )


class Vol3CmdScan(_Base):
    """Command history from windows.cmdline.CmdScan plugin."""

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ids = self._pid_index(self._processes(request))
        rows = mp.map_cmdscan(self._vol(request, "windows.cmdline.CmdScan"))
        if rows:
            yield ExtractionResult(
                "console_history", self._table("console_history", rows, request, ids)
            )
