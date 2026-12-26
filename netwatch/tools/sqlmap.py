"""sqlmap wrapper: run the real sqlmap if it is installed.

netwatch does not bundle sqlmap. If the `sqlmap` command is on PATH this
tool builds a conservative command line (batch mode, low level/risk by
default, detection only unless DUMP is explicitly enabled) and streams
its output. Only test systems you own or are authorized to test.
"""
import shutil
import subprocess

from .. import Option, register


def build_command(values: dict) -> list[str]:
    cmd = ["sqlmap", "-u", values["URL"], "--batch",
           f"--level={values['LEVEL']}", f"--risk={values['RISK']}"]
    if values.get("PARAM"):
        cmd += ["-p", values["PARAM"]]
    if values.get("TECHNIQUE"):
        cmd += [f"--technique={values['TECHNIQUE']}"]
    if values.get("DBMS"):
        cmd += [f"--dbms={values['DBMS']}"]
    if values.get("DUMP", "").lower() in ("1", "true", "yes"):
        cmd += ["--dbs"]
    return cmd


def _validate(values: dict) -> str | None:
    for name, lo, hi in (("LEVEL", 1, 5), ("RISK", 1, 3)):
        try:
            value = int(values[name])
        except ValueError:
            return f"{name} must be a number {lo}-{hi}."
        if not lo <= value <= hi:
            return f"{name} must be between {lo} and {hi}."
    return None


def _run(values: dict, shell) -> None:
    error = _validate(values)
    if error:
        print(error)
        return
    if not shutil.which("sqlmap"):
        print("sqlmap tidak ditemukan di PATH. Install dulu:")
        print("  pip install sqlmap        (atau)")
        print("  git clone https://github.com/sqlmapproject/sqlmap")
        print("Lalu jalankan tool ini lagi. Untuk cek cepat tanpa sqlmap, "
              "pakai audit/sql_check.")
        return
    cmd = build_command(values)
    print("Pastikan target ini milik lu / lu punya izin mengujinya.")
    print("Menjalankan:", " ".join(cmd))
    try:
        subprocess.run(cmd)  # list form, no shell; output streams live
    except KeyboardInterrupt:
        print("\nDihentikan.")
    except OSError as exc:
        print(f"Gagal menjalankan sqlmap ({exc}).")


register(
    "audit", "sqlmap",
    "Run sqlmap against a URL (requires sqlmap installed)",
    "Wrapper around the external sqlmap tool with conservative defaults: "
    "--batch, LEVEL 1, RISK 1, detection only. Set DUMP true to also list "
    "databases (--dbs) on a system you own. Install sqlmap separately "
    "(pip install sqlmap). Only test systems you are authorized to test.",
    [
        Option("URL", "Target URL with a parameter, e.g. http://localhost/item?id=1"),
        Option("PARAM", "Parameter to test (blank = sqlmap decides)",
               required=False, default=""),
        Option("LEVEL", "sqlmap level 1-5", required=False, default="1"),
        Option("RISK", "sqlmap risk 1-3", required=False, default="1"),
        Option("TECHNIQUE", "Techniques, e.g. BEUSTQ (blank = all)",
               required=False, default=""),
        Option("DBMS", "Force DBMS, e.g. mysql (blank = auto)",
               required=False, default=""),
        Option("DUMP", "Also list databases with --dbs (true/false)",
               required=False, default="false"),
    ],
    _run,
)
