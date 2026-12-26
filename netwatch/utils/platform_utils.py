"""Small cross-platform helpers. Nothing here should need root/admin."""
import platform
import shutil
import subprocess

IS_WINDOWS = platform.system() == "Windows"


def run(cmd: list[str], timeout: float = 10.0) -> tuple[int, str]:
    """Run a system command and return (exit_code, combined_output).

    Never uses shell=True: `cmd` is always a list, so there is no shell
    injection surface even if a hostname/argument comes from user input.
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except FileNotFoundError:
        return 127, f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Timed out after {timeout}s: {' '.join(cmd)}"


def which(name: str) -> str | None:
    return shutil.which(name)


def ping_command(host: str, count: int) -> list[str]:
    flag = "-n" if IS_WINDOWS else "-c"
    return ["ping", flag, str(count), host]


def traceroute_command(host: str, max_hops: int) -> list[str]:
    if IS_WINDOWS:
        return ["tracert", "-h", str(max_hops), host]
    return ["traceroute", "-m", str(max_hops), host]


def is_admin() -> bool:
    """Elevated right now? Administrator on Windows, root (euid 0) elsewhere.
    Used only to word a hint well — never to gate a feature, since some setups
    (e.g. Linux capabilities on the Python binary) allow raw sockets without
    root, so the real test is always still the actual OSError/PermissionError."""
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    import os
    return hasattr(os, "geteuid") and os.geteuid() == 0


def elevation_hint(feature: str) -> str:
    """One friendly, platform-specific line for a PermissionError/OSError from
    something needing raw sockets or packet capture — used instead of a bare
    traceback so the fix is obvious."""
    if IS_WINDOWS:
        return (f"{feature} needs Administrator privileges (and Npcap installed — "
                "https://npcap.com). Run your terminal as Administrator.")
    return f"{feature} needs root privileges. Run netwatch with sudo."
