"""VEIL SOC launcher.

Double-click the built .exe to start the Streamlit dashboard. This launcher
locates the project's virtualenv relative to its own location and runs
`streamlit run app.py` inside it, so the dashboard picks up findings_mock.jsonl
(or findings.jsonl) and can shell out to run_inference.py with the same venv.

It is NOT a self-contained bundle — the .venv/ folder and the project files
must sit alongside the .exe (which is exactly how the folder is laid out).
"""

import os
import subprocess
import sys


def base_dir() -> str:
    if getattr(sys, "frozen", False):
        # Running as a PyInstaller onefile exe: the exe lives in the project root.
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def ensure_streamlit_credentials() -> None:
    """Pre-create ~/.streamlit/credentials.toml so Streamlit's first-run email
    onboarding prompt does not block startup on a fresh machine."""
    cred_dir = os.path.join(os.path.expanduser("~"), ".streamlit")
    cred_file = os.path.join(cred_dir, "credentials.toml")
    if os.path.isfile(cred_file):
        return
    try:
        os.makedirs(cred_dir, exist_ok=True)
        with open(cred_file, "w", encoding="utf-8") as fh:
            fh.write('[general]\nemail = ""\n')
    except OSError:
        pass  # non-fatal; the prompt may appear but the app still runs


def pause() -> None:
    try:
        input("\nPress Enter to close this window...")
    except EOFError:
        pass


def main() -> int:
    base = base_dir()
    python = os.path.join(base, ".venv", "Scripts", "python.exe")
    app = os.path.join(base, "app.py")

    missing = []
    if not os.path.isfile(python):
        missing.append(".venv\\Scripts\\python.exe")
    if not os.path.isfile(app):
        missing.append("app.py")
    if missing:
        print("ERROR: could not find the following next to the launcher:")
        for m in missing:
            print(f"  - {m}")
        print(f"\nLauncher folder: {base}")
        print("Keep this .exe in the project folder (next to app.py and .venv).")
        pause()
        return 1

    ensure_streamlit_credentials()

    cmd = [
        python, "-m", "streamlit", "run", app,
        "--browser.gatherUsageStats", "false",
    ]
    print("VEIL SOC - starting the dashboard...", flush=True)
    print(f"Folder: {base}", flush=True)
    print("Streamlit will open http://localhost:8501 in your browser.\n", flush=True)

    try:
        proc = subprocess.Popen(cmd, cwd=base)
    except OSError as exc:
        print(f"ERROR: failed to launch Streamlit: {exc}")
        pause()
        return 1

    code = proc.wait()
    print(f"\nDashboard stopped (exit code {code}).", flush=True)
    if code != 0:
        pause()
    return code


if __name__ == "__main__":
    sys.exit(main())
