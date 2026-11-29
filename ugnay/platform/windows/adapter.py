"""Windows implementation of the platform network interface."""

from importlib.resources import as_file, files
import json
import subprocess
import sys

from ..interface import (
    PlatformHelperError,
    PlatformResponseError,
    PlatformTimeoutError,
    PlatformUnsupportedError,
)


class WindowsNetworkPlatform:
    """Runs the isolated native Windows helper programs packaged with UGNAY."""

    _RESOURCE_PACKAGE = "ugnay.platform.windows"

    @staticmethod
    def _require_windows():
        if sys.platform != "win32":
            raise PlatformUnsupportedError("Native network discovery currently supports Windows only.")

    def _run_helper(self, resource_name, *, timeout, input_data=None):
        self._require_windows()
        resource = files(self._RESOURCE_PACKAGE).joinpath(resource_name)
        try:
            with as_file(resource) as helper:
                return subprocess.run(
                    [sys.executable, "-I", "-X", "utf8", str(helper)],
                    input=input_data,
                    capture_output=True,
                    encoding="utf-8",
                    check=True,
                    timeout=timeout,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
        except subprocess.TimeoutExpired as error:
            raise PlatformTimeoutError(str(error)) from error
        except subprocess.CalledProcessError as error:
            detail = (error.stderr or "").strip().splitlines()
            raise PlatformHelperError(detail[0] if detail else "The Windows helper exited unsuccessfully.") from error
        except (OSError, UnicodeError) as error:
            raise PlatformHelperError(str(error)) from error

    @staticmethod
    def _json_output(completed, context):
        try:
            return json.loads(completed.stdout)
        except (TypeError, ValueError) as error:
            raise PlatformResponseError(f"Windows returned invalid {context} JSON.") from error

    def network_records(self):
        records = self._json_output(self._run_helper("windows_network.py", timeout=60), "network configuration")
        if isinstance(records, dict):
            records = [records]
        if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
            raise PlatformResponseError("Windows returned an unexpected network configuration format.")
        return records

    def icmp_probe(self, address, timeout_ms, process_timeout):
        completed = self._run_helper(
            "icmp_probe.py",
            timeout=process_timeout,
            input_data=json.dumps({"IPAddress": address, "TimeoutMs": timeout_ms}),
        )
        reply = self._json_output(completed, "ICMP probe response")
        if not isinstance(reply, dict):
            raise PlatformResponseError("Windows returned an invalid ICMP probe response.")
        return reply
