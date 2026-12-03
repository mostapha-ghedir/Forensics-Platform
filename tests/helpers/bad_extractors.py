"""Extractors that misbehave, to prove the runner isolates the control process."""

import os
import time


class Crashes:
    def run(self, request):
        raise RuntimeError("boom")


class Hangs:
    def run(self, request):
        time.sleep(60)
        return []


class HardDies:
    def run(self, request):
        os._exit(13)  # simulates a segfault in a native parser


class EatsMemory:
    """Allocates memory in chunks until killed/failed; used to test memory limits."""

    def run(self, request):
        chunks = []
        try:
            while True:
                chunks.append(bytearray(32 * 1024 * 1024))
                time.sleep(0.05)
        except BaseException:
            raise
        return []
