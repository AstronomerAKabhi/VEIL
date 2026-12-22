"""VEIL SOC Dashboard — native desktop launcher.

Wraps the Streamlit dashboard in a PyWebView window so the demo runs as a
desktop application instead of a browser tab. No browser is opened: Streamlit
runs with ``server.headless=true`` and the window is the only UI.

Two execution modes:

* **From source** (``python app_launcher.py``): Streamlit is started in-process
  on a daemon thread via ``streamlit.web.cli``, exactly as a normal
  ``streamlit run app.py`` would, and the window points at it.

* **Frozen** (``VEIL_SOC_App.exe`` built with PyInstaller): the exe is a thin
  launcher. It starts ``streamlit run app.py`` as a child process using the
  project's ``.venv`` interpreter, then wraps it in the native window. The app
  itself is deliberately NOT bundled: it needs torch/transformers (the AI
  mentor) and shells out to ``run_inference.py``, so a bundled copy would be
  multi-gigabyte and would break live inference. Keep the exe next to app.py
  and .venv (which is how the project folder is laid out).

Closing the window shuts the server down and exits the process, so no orphaned
Streamlit server is left listening on the port.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

APP_TITLE = "VEIL SOC Dashboard"
WINDOW_WIDTH = 1280
WINDOW_HEIGHT = 800
DEFAULT_PORT = 8501
PORT_SCAN_LIMIT = 50          # try 8501..8550 if the default port is busy
STARTUP_TIMEOUT = 180.0       # s — first-run torch/transformers imports are slow
HEALTH_PATH = "/_stcore/health"
LOG_FILE_NAME = "veil_launcher.log"
CHILD_LOG_NAME = "veil_streamlit.log"

log = logging.getLogger("veil.launcher")


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------
def is_frozen() -> bool:
    """True when running as a PyInstaller-built executable."""
    return bool(getattr(sys, "frozen", False))


def base_dir() -> str:
    """Project folder: next to the exe when frozen, next to this file otherwise."""
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def setup_logging(base: str) -> None:
    handlers: list[logging.Handler] = []
    try:
        handlers.append(logging.FileHandler(os.path.join(base, LOG_FILE_NAME), encoding="utf-8"))
    except OSError:
        pass
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def ensure_streamlit_credentials() -> None:
    """Pre-create ~/.streamlit/credentials.toml so Streamlit's first-run email
    onboarding prompt cannot block a headless start on a fresh machine."""
    cred_dir = os.path.join(os.path.expanduser("~"), ".streamlit")
    cred_file = os.path.join(cred_dir, "credentials.toml")
    if os.path.isfile(cred_file):
        return
    try:
        os.makedirs(cred_dir, exist_ok=True)
        with open(cred_file, "w", encoding="utf-8") as fh:
            fh.write('[general]\nemail = ""\n')
    except OSError:
        pass  # non-fatal


def console_is_ours_only() -> bool:
    """True when this process is the only one attached to its console.

    Double-clicking the exe in Explorer gives it a fresh console of its own, so
    hiding that is safe. When the exe is started from an existing terminal, the
    console belongs to the user's shell — never hide it.
    """
    try:
        import ctypes
        from ctypes import wintypes

        buf = (wintypes.DWORD * 8)()
        attached = ctypes.windll.kernel32.GetConsoleProcessList(buf, len(buf))
        return attached == 1
    except Exception:  # pragma: no cover - best effort
        return False


def hide_console() -> None:
    """Hide the console window that accompanies a --onefile console build.

    A visible terminal behind the splash screen ruins the "native app" look.
    The console is only hidden when it was created for this process alone; a
    console shared with the user's shell is left untouched. Set
    VEIL_KEEP_CONSOLE=1 to always keep it (useful when debugging the exe).
    """
    if not is_frozen() or os.environ.get("VEIL_KEEP_CONSOLE") == "1":
        return
    if not console_is_ours_only():
        log.info("Console shared with another process — leaving it visible.")
        return
    try:
        import ctypes

        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:  # pragma: no cover - best effort cosmetic step
        pass


def fatal_error(message: str) -> None:
    """Log an unrecoverable error and, when frozen, surface it without a console."""
    log.error(message)
    if not is_frozen():
        return
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, message, APP_TITLE, 0x10)  # MB_ICONERROR
    except Exception:  # pragma: no cover
        pass


# ---------------------------------------------------------------------------
# Ports and readiness
# ---------------------------------------------------------------------------
def port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    """True if nothing is listening on ``port``.

    Note: SO_REUSEADDR is deliberately NOT set — on Windows it lets a socket
    bind a port that is already in use, which would silently pick a busy port.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def pick_port(preferred: int = DEFAULT_PORT) -> int:
    for port in range(preferred, preferred + PORT_SCAN_LIMIT):
        if port_is_free(port):
            return port
    raise RuntimeError(
        f"No free port found in {preferred}-{preferred + PORT_SCAN_LIMIT - 1}."
    )


def dashboard_is_up(port: int, timeout: float = 1.5) -> bool:
    """Poll Streamlit's health endpoint (returns 'ok' once the runtime is ready)."""
    url = f"http://127.0.0.1:{port}{HEALTH_PATH}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status == 200 and resp.read(16).strip().lower().startswith(b"ok")
    except Exception:
        return False


def wait_for_dashboard(port: int, proc: subprocess.Popen | None = None,
                       timeout: float = STARTUP_TIMEOUT) -> bool:
    """Block until the dashboard answers, the child dies, or the timeout hits."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            log.error("Streamlit exited during startup (code %s).", proc.returncode)
            return False
        if dashboard_is_up(port):
            return True
        time.sleep(0.35)
    log.error("Dashboard did not become ready within %.0fs.", timeout)
    return False


# ---------------------------------------------------------------------------
# Server startup — in-process (source) and subprocess (frozen)
# ---------------------------------------------------------------------------
def _neutralise_signal_handlers() -> None:
    """Stop Streamlit installing SIGINT/SIGTERM handlers.

    ``streamlit.web.bootstrap.run`` calls ``signal.signal`` unconditionally,
    which raises ``ValueError: signal only works in main thread`` when the
    server runs on our background thread. The window owns the lifecycle here,
    so Streamlit's handlers are unnecessary — closing the window exits the
    process and takes the daemon thread with it.
    """
    try:
        from streamlit.web import bootstrap as st_bootstrap

        if hasattr(st_bootstrap, "_set_up_signal_handler"):
            st_bootstrap._set_up_signal_handler = lambda server: None
    except Exception:  # pragma: no cover - defensive against API changes
        pass


def _streamlit_argv(port: int, app_path: str) -> list[str]:
    return [
        "streamlit", "run", app_path,
        "--server.headless=true",
        "--server.address=127.0.0.1",
        f"--server.port={port}",
        "--server.fileWatcherType=none",
        "--browser.gatherUsageStats=false",
    ]


def start_server_in_thread(port: int, app_path: str, base: str) -> threading.Thread:
    """Start Streamlit in-process on a daemon thread (source mode)."""
    def _run() -> None:
        try:
            os.chdir(base)
            _neutralise_signal_handlers()
            sys.argv = _streamlit_argv(port, app_path)

            from streamlit.web import cli as stcli

            stcli.main()  # blocks for the lifetime of the server
        except SystemExit:
            pass  # click exits cleanly when the server stops
        except BaseException:  # pragma: no cover - surfaced in the log
            log.exception("Streamlit thread failed.")

    thread = threading.Thread(target=_run, name="streamlit-server", daemon=True)
    thread.start()
    log.info("Streamlit started in-process on port %d.", port)
    return thread


def start_server_subprocess(port: int, app_path: str, base: str) -> subprocess.Popen:
    """Start Streamlit as a child process using the project's venv (frozen mode)."""
    python = os.path.join(base, ".venv", "Scripts", "python.exe")
    if not os.path.isfile(python):
        raise RuntimeError(
            f"Python interpreter not found at:\n{python}\n\n"
            "Keep VEIL_SOC_App.exe in the project folder, next to app.py and .venv."
        )

    cmd = [python, "-m", *_streamlit_argv(port, app_path)]

    creationflags = 0
    if os.name == "nt":  # don't pop a second console window for the child
        creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

    # Child output goes to its own file: sharing one handle with the launcher's
    # log handler loses writes on Windows (the inherited handle races the handler).
    log_path = os.path.join(base, CHILD_LOG_NAME)
    log_handle = open(log_path, "w", encoding="utf-8", errors="replace")
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=base,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    finally:
        log_handle.close()  # the child keeps its own duplicated handle

    log.info(
        "Streamlit child process started (pid %s) on port %d; its output goes to %s.",
        proc.pid, port, CHILD_LOG_NAME,
    )
    return proc


def stop_server(handle: threading.Thread | subprocess.Popen | None) -> None:
    """Shut the dashboard down. Called when the window closes."""
    if handle is None:
        return

    if isinstance(handle, subprocess.Popen):
        if handle.poll() is None:
            try:
                handle.terminate()
                handle.wait(timeout=5)
            except Exception:
                pass
        if handle.poll() is None:  # still alive — kill the whole tree
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(handle.pid), "/T", "/F"],
                    capture_output=True, timeout=10,
                )
            except Exception:
                pass
        log.info("Streamlit child process stopped.")
        return

    # In-process: ask the runtime to stop, then let process exit finish the job
    # (the server thread is a daemon, so it cannot outlive the window).
    try:
        from streamlit.runtime import Runtime

        Runtime.instance().stop()
    except Exception:
        pass
    log.info("Streamlit runtime stopped.")


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------
SPLASH_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  html, body {
    margin: 0; height: 100%; overflow: hidden;
    background: radial-gradient(circle at 50% 30%, #2b2b40 0%, #1e1e2d 55%, #151521 100%);
    color: #ffffff; font-family: 'Segoe UI', system-ui, sans-serif;
    -webkit-user-select: none; user-select: none;
  }
  .wrap {
    height: 100%; display: flex; flex-direction: column;
    align-items: center; justify-content: center; gap: 22px;
  }
  .mark {
    width: 74px; height: 74px; border-radius: 18px;
    background: #6c5ce7; display: flex; align-items: center;
    justify-content: center; font-size: 38px;
    box-shadow: 0 12px 40px rgba(108, 92, 231, .45);
  }
  h1 { margin: 0; font-size: 26px; letter-spacing: .5px; font-weight: 600; }
  p  { margin: 0; color: #9a9ab0; font-size: 14px; letter-spacing: .3px; }
  .spinner {
    margin-top: 8px; width: 26px; height: 26px; border-radius: 50%;
    border: 3px solid #34344c; border-top-color: #6c5ce7;
    animation: spin 0.9s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>
  <div class="wrap">
    <div class="mark">&#128737;</div>
    <h1>VEIL SOC</h1>
    <p>Starting the dashboard&hellip;</p>
    <div class="spinner"></div>
  </div>
</body>
</html>
"""

ERROR_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  html, body {
    margin: 0; height: 100%; background: #1e1e2d; color: #fff;
    font-family: 'Segoe UI', system-ui, sans-serif;
  }
  .wrap { height: 100%; display: flex; flex-direction: column;
          align-items: center; justify-content: center; gap: 14px; padding: 40px;
          box-sizing: border-box; text-align: center; }
  h1 { color: #e74c3c; font-size: 22px; margin: 0; }
  p  { color: #9a9ab0; font-size: 14px; margin: 0; max-width: 640px; line-height: 1.5; }
  code { color: #fff; background: #2b2b40; padding: 2px 6px; border-radius: 4px; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>The dashboard failed to start</h1>
    <p>See <code>veil_launcher.log</code> and <code>veil_streamlit.log</code> next to the application for details.</p>
    <p>__DETAIL__</p>
  </div>
</body>
</html>
"""


def _load_when_ready(window, url: str, port: int,
                     handle: threading.Thread | subprocess.Popen) -> None:
    """Wait for Streamlit, then replace the splash screen with the dashboard."""
    proc = handle if isinstance(handle, subprocess.Popen) else None
    try:
        if wait_for_dashboard(port, proc=proc):
            window.load_url(url)
            log.info("Dashboard loaded: %s", url)
        else:
            detail = "Streamlit did not become ready. Check veil_launcher.log."
            try:
                window.load_html(ERROR_HTML.replace("__DETAIL__", detail))
            except Exception:
                pass
    except Exception:
        # Window was closed while we were waiting — nothing left to do.
        log.info("Window closed before the dashboard finished loading.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    base = base_dir()
    setup_logging(base)
    log.info("VEIL SOC launcher starting (frozen=%s, base=%s)", is_frozen(), base)

    hide_console()

    try:
        import webview  # late import: the error path below reports cleanly
    except Exception as exc:
        log.exception("pywebview import failed.")
        fatal_error(
            "The desktop window library (pywebview) could not be loaded:\n\n"
            f"{exc}"
        )
        return 1

    app_path = os.path.join(base, "app.py")
    if not os.path.isfile(app_path):
        fatal_error(
            "app.py was not found next to the launcher.\n\n"
            f"Expected: {app_path}\n\n"
            "Keep VEIL_SOC_App.exe in the project folder (with app.py and .venv)."
        )
        return 1

    ensure_streamlit_credentials()

    try:
        port = pick_port()
    except RuntimeError as exc:
        fatal_error(str(exc))
        return 1

    url = f"http://localhost:{port}"
    log.info("Dashboard URL: %s", url)

    # Start the server before the window so the splash covers the warm-up.
    handle: threading.Thread | subprocess.Popen | None = None
    try:
        use_subprocess = is_frozen() or os.environ.get("VEIL_FORCE_SUBPROCESS") == "1"
        if use_subprocess:
            handle = start_server_subprocess(port, app_path, base)
        else:
            handle = start_server_in_thread(port, app_path, base)
    except Exception as exc:
        log.exception("Could not start Streamlit.")
        fatal_error(f"Could not start the dashboard:\n\n{exc}")
        return 1

    window = webview.create_window(
        APP_TITLE,
        html=SPLASH_HTML,
        width=WINDOW_WIDTH,
        height=WINDOW_HEIGHT,
        min_size=(1024, 700),
        background_color="#1e1e2d",
        text_select=True,
    )

    threading.Thread(
        target=_load_when_ready, args=(window, url, port, handle),
        name="dashboard-waiter", daemon=True,
    ).start()

    try:
        webview.start()  # blocks until the window is closed
    except Exception as exc:
        log.exception("The dashboard window could not be opened.")
        message = f"The dashboard window could not be opened:\n\n{exc}"
        if "webview2" in str(exc).lower():
            message += (
                "\n\nInstall the Microsoft Edge WebView2 Runtime "
                "(Evergreen) and start the app again."
            )
        fatal_error(message)
        stop_server(handle)
        return 1
    else:
        log.info("Window closed — shutting down.")
        stop_server(handle)

    # Guarantee the process (and the daemon server thread) is gone even if a
    # library left a non-daemon thread behind.
    logging.shutdown()
    os._exit(0)


if __name__ == "__main__":
    if is_frozen():
        try:
            sys.exit(main())
        except Exception as exc:  # pragma: no cover
            fatal_error(f"Unexpected error:\n\n{exc}")
            os._exit(1)
    else:
        sys.exit(main())
