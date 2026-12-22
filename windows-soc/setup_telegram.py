#!/usr/bin/env python3
"""Configure Telegram alerts for the VEIL Windows SOC dashboard.

Writes ``.streamlit/secrets.toml`` (or ``telegram_config.json``), verifies the
credentials against the Telegram Bot API, and sends one test message so you know
the pair works before you rely on it.

The token is read locally — from a prompt, an existing JSON file, or flags —
and is never printed in full.

Usage
-----
    python setup_telegram.py
        Prompt for the bot token (hidden input) and chat id.

    python setup_telegram.py --from "D:\\Ubuntu\\Ubuntu Shared Folder\\detector\\webhook_config.json"
        Reuse the pair the Ubuntu VM already uses (same {"bot_token","chat_id"} keys).

    python setup_telegram.py --token 123456:AA... --chat-id 9047703862 --json
        Non-interactive; write telegram_config.json instead of secrets.toml.

Options
-------
    --from PATH     JSON file containing bot_token/chat_id (or token/chat).
    --token T       Bot token (else prompted, else read from --from).
    --chat-id C     Chat id   (else prompted, else read from --from).
    --json          Write telegram_config.json in the project root instead of
                    .streamlit/secrets.toml.
    --no-test       Skip the test message (verification still runs).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRETS_PATH = os.path.join(BASE_DIR, ".streamlit", "secrets.toml")
JSON_PATH = os.path.join(BASE_DIR, "telegram_config.json")
API_BASE = os.environ.get("VEIL_TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------
def _from_json(path: str) -> tuple[str, str]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise SystemExit(f"{path}: expected a JSON object.")
    section = data.get("telegram") if isinstance(data.get("telegram"), dict) else data
    token = str(section.get("bot_token") or section.get("token") or "").strip()
    chat = str(section.get("chat_id") or section.get("chat") or "").strip()
    return token, chat


def resolve_credentials(args) -> tuple[str, str]:
    token = (args.token or "").strip()
    chat = (args.chat_id or "").strip()

    if args.from_file:
        file_token, file_chat = _from_json(args.from_file)
        token = token or file_token
        chat = chat or file_chat
        print(f"Read credentials from {args.from_file}")

    if not token:
        token = getpass.getpass("Telegram bot token (hidden): ").strip()
    if not chat:
        chat = input("Chat id (e.g. 9047703862): ").strip()

    if not token or not chat:
        raise SystemExit("Both a bot token and a chat id are required.")
    if ":" not in token:
        raise SystemExit(
            "That does not look like a bot token — expected '<digits>:<secret>' "
            "from @BotFather."
        )
    return token, chat


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
def _get(url: str, timeout: float = 15.0) -> tuple[bool, dict]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return True, json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return False, json.loads(body)
        except ValueError:
            return False, {"description": body or f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError) as exc:
        return False, {"description": str(exc)}


def verify_token(token: str) -> str | None:
    """Return the bot username when the token is valid, else None."""
    ok, payload = _get(f"{API_BASE}/bot{token}/getMe")
    if ok and payload.get("ok"):
        bot = payload.get("result", {})
        return bot.get("username") or bot.get("first_name") or "bot"
    detail = payload.get("description", "unknown error")
    print(f"  [FAIL] token rejected: {detail}")
    if "Unauthorized" in detail:
        print("         Copy the token again from @BotFather (/mybots -> API Token).")
    return None


# ---------------------------------------------------------------------------
# Writing the config
# ---------------------------------------------------------------------------
def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def write_secrets(path: str, token: str, chat: str) -> None:
    """Insert/replace the [telegram] table, preserving any other sections."""
    section = (
        "[telegram]\n"
        f'bot_token = "{_toml_escape(token)}"\n'
        f'chat_id = "{_toml_escape(chat)}"\n'
    )

    existing = ""
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as handle:
            existing = handle.read()

    kept: list[str] = []
    skipping = False
    for line in existing.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            skipping = stripped == "[telegram]"
        if not skipping:
            kept.append(line)

    body = "\n".join(kept).rstrip("\n")
    text = (body + "\n\n" if body else "") + section

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_json(path: str, token: str, chat: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump({"bot_token": token, "chat_id": chat}, handle, indent=2)
        handle.write("\n")


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-2:]}"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Configure and test Telegram alerts for the VEIL dashboard.",
        add_help=True,
    )
    parser.add_argument("--from", dest="from_file", metavar="PATH",
                        help="JSON file with bot_token/chat_id (e.g. the VM's webhook_config.json)")
    parser.add_argument("--token", help="bot token (otherwise prompted)")
    parser.add_argument("--chat-id", dest="chat_id", help="chat id (otherwise prompted)")
    parser.add_argument("--json", action="store_true",
                        help="write telegram_config.json instead of .streamlit/secrets.toml")
    parser.add_argument("--no-test", dest="no_test", action="store_true",
                        help="skip the test message")
    args = parser.parse_args()

    if not os.path.isdir(BASE_DIR):
        raise SystemExit(f"Project folder not found: {BASE_DIR}")

    token, chat = resolve_credentials(args)

    print("Checking the token with Telegram ...")
    username = verify_token(token)
    if username is None:
        print("\nNothing was written. Fix the token and run this again.")
        return 1
    print(f"  [OK]   token belongs to @{username}")

    target = JSON_PATH if args.json else SECRETS_PATH
    write_secrets_or_json = write_json if args.json else write_secrets
    write_secrets_or_json(target, token, chat)
    print(f"  [OK]   wrote {target}")

    sys.path.insert(0, BASE_DIR)
    try:
        import telegram_alerts
    except Exception as exc:  # pragma: no cover - project import problem
        print(f"  [warn] could not load telegram_alerts ({exc}); config is still written.")
        telegram_alerts = None

    if telegram_alerts is not None:
        state = telegram_alerts.status(telegram_alerts.load_config())
        print(f"  [OK]   app sees: configured={state['configured']} "
              f"source={state['source']} bot={state['bot']} chat={state['chat']}")

        if not args.no_test:
            print("Sending a test message ...")
            ok, message = telegram_alerts.send_test()
            if ok:
                print(f"  [OK]   test message delivered to chat {mask(chat)} — "
                      "check Telegram.")
            else:
                print(f"  [FAIL] delivery failed: {message}")
                if "chat not found" in str(message).lower():
                    print("         The bot cannot message you until you press START "
                          "in that chat, or the chat_id is wrong.")
                    print("         Confirm the id at "
                          f"{API_BASE}/bot<TOKEN>/getUpdates")
                return 1

    print("\nDone. Start the dashboard and open AI Settings -> Telegram Alerts.")
    print("Enable 'Send Telegram alerts for HIGH findings on remote scan' there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
