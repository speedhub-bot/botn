#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bouygues Telecom Cookie Validator — Telegram Bot
Send cookie files (.json / .txt / .zip) or paste cookie text to validate.
"""
from __future__ import annotations

import asyncio
import html
import io
import logging
import os
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from telegram import Document, InputFile, Update
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from bouygues_engine import (
    CookieFormatError,
    format_account_lines,
    format_result_text,
    full_validate_cookies,
    iter_cookie_files_from_bytes,
    parse_cookies_text,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("bouygues_bot")

# ╔══════════════════════════════════════════════════════════╗
#  CONFIGURATION — edit token here (same style as other bots)
# ╚══════════════════════════════════════════════════════════╝
BOT_TOKEN = "8519999205:AAHvFW4WUGQOO3DqwbuirfngkIk0NKntJTg"
OWNER_ID = 8002687940
OWNER_UN = "@DEADLINEHERE5"
PROXY = os.getenv("BT_PROXY", "").strip() or os.getenv("HTTPS_PROXY", "").strip() or None
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_BATCH_FILES = 50
WORKERS = 3

_executor = ThreadPoolExecutor(max_workers=WORKERS)
_active_jobs: dict[int, bool] = {}


def _proxy() -> str | None:
    return PROXY


def _status_icon(valid: bool | None) -> str:
    if valid is True:
        return "✅"
    if valid is False:
        return "❌"
    return "❓"


def _format_account_html(result: dict[str, Any]) -> str:
    lines = []
    if result.get("email"):
        lines.append(f"Email address: <code>{html.escape(result['email'])}</code>")
    if result.get("linked_account"):
        lines.append(f"· Linked account: <code>{html.escape(result['linked_account'])}</code>")
    return "\n".join(lines)


def _format_summary_html(results: list[dict[str, Any]]) -> str:
    valid = sum(1 for r in results if r.get("valid") is True)
    dead = sum(1 for r in results if r.get("valid") is False)
    unknown = len(results) - valid - dead
    lines = [
        "<b>📊 Bouygues Check Complete</b>",
        "",
        f"✅ Valid: <b>{valid}</b>",
        f"❌ Dead: <b>{dead}</b>",
        f"❓ Unknown: <b>{unknown}</b>",
        f"📁 Total: <b>{len(results)}</b>",
        "",
    ]
    for r in results[:20]:
        icon = _status_icon(r.get("valid"))
        name = html.escape(r.get("file", "?"))
        verdict = html.escape(r.get("verdict", r.get("error", ""))[:80])
        account_block = _format_account_html(r)
        block = f"{icon} <code>{name}</code>\n<i>{verdict}</i>"
        if account_block:
            block += f"\n{account_block}"
        lines.append(block)
    if len(results) > 20:
        lines.append(f"\n<i>…and {len(results) - 20} more in the results file.</i>")
    return "\n".join(lines)


def _validate_one(label: str, cookies: list[dict]) -> dict[str, Any]:
    return full_validate_cookies(cookies, label, _proxy())


async def _run_batch(items: list[tuple[str, list[dict]]]) -> list[dict[str, Any]]:
    loop = asyncio.get_running_loop()
    tasks = [
        loop.run_in_executor(_executor, _validate_one, label, cookies)
        for label, cookies in items
    ]
    return list(await asyncio.gather(*tasks))


def _build_results_file(results: list[dict[str, Any]]) -> bytes:
    chunks = []
    for r in results:
        chunks.append("=" * 60)
        chunks.append(format_result_text(r))
        chunks.append("")
    return "\n".join(chunks).encode("utf-8")


def _build_hits_zip(results: list[dict[str, Any]], raw_items: list[tuple[str, list[dict]]]) -> bytes | None:
    valid_results = [r for r in results if r.get("valid") is True]
    if not valid_results:
        return None
    by_name = {label: cookies for label, cookies in raw_items}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info_lines = []
        for result in valid_results:
            name = result.get("file", "cookies")
            cookies = by_name.get(name)
            if not cookies:
                continue
            header = "\n".join(format_account_lines(result))
            if header:
                info_lines.append(f"[{name}]\n{header}")
            lines = []
            if header:
                lines.extend([f"# {line}" for line in format_account_lines(result)])
                lines.append("")
            for c in cookies:
                dom = c.get("domain", "")
                path = c.get("path", "/")
                secure = "TRUE" if c.get("secure", True) else "FALSE"
                exp = str(c.get("expiration", "0"))
                lines.append(f"{dom}\tTRUE\t{path}\t{secure}\t{exp}\t{c['name']}\t{c['value']}")
            zf.writestr(f"valid_{name}.txt", "\n".join(lines))
        if info_lines:
            zf.writestr("accounts_info.txt", "\n\n".join(info_lines))
    buf.seek(0)
    return buf.read()


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = (
        "<b>📡 Bouygues Cookie Validator</b>\n\n"
        "Validates Microsoft-federated cookies for "
        "<b>www.bouyguestelecom.fr</b> (Espace Client).\n\n"
        "<b>Send:</b>\n"
        "• Cookie file — <code>.json</code> / <code>.txt</code> / <code>.zip</code>\n"
        "• Pasted cookie text (JSON, Netscape, or header string)\n\n"
        "<b>Commands:</b>\n"
        "/help — usage\n"
        "/stop — cancel running check"
    )
    await update.message.reply_text(text, parse_mode=ParseMode.HTML)


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = (
        "<b>📖 Help</b>\n\n"
        "<b>Supported formats</b>\n"
        "• Browser JSON export\n"
        "• Netscape <code>.txt</code>\n"
        "• Header string <code>name=value; name2=value2</code>\n"
        "• ZIP with multiple cookie files\n\n"
        "<b>Checks performed</b>\n"
        "1. Microsoft session alive\n"
        "2. Bouygues OAuth redirect flow\n"
        "3. Dashboard / CAS bridge detection\n\n"
        f"<b>Proxy:</b> {'enabled' if PROXY else 'not set'} (<code>BT_PROXY</code> env)\n"
        f"<b>Max file size:</b> {MAX_FILE_BYTES // (1024 * 1024)} MB"
    )
    await update.message.reply_text(text, parse_mode=ParseMode.HTML)


async def cmd_stop(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    uid = update.effective_user.id
    if _active_jobs.get(uid):
        _active_jobs[uid] = False
        await update.message.reply_text("🛑 Stop requested. Finishing current item…")
    else:
        await update.message.reply_text("No active check running.")


async def _guard_access(update: Update) -> bool:
    if not update.effective_user:
        return False
    return True


async def _process_items(
    update: Update,
    items: list[tuple[str, list[dict]]],
    source_label: str,
) -> None:
    uid = update.effective_user.id
    if _active_jobs.get(uid):
        await update.message.reply_text("⏳ A check is already running. Use /stop first.")
        return

    _active_jobs[uid] = True
    status = await update.message.reply_text(
        f"⏳ Checking <b>{len(items)}</b> file(s) from <code>{html.escape(source_label)}</code>…",
        parse_mode=ParseMode.HTML,
    )

    results: list[dict[str, Any]] = []
    try:
        for i, (label, cookies) in enumerate(items, 1):
            if not _active_jobs.get(uid, True):
                break
            await status.edit_text(
                f"⏳ Checking <b>{i}/{len(items)}</b>\n<code>{html.escape(label)}</code>",
                parse_mode=ParseMode.HTML,
            )
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(_executor, _validate_one, label, cookies)
            results.append(result)

            if result.get("valid") is True:
                hit_text = (
                    f"✅ <b>HIT</b> — <code>{html.escape(label)}</code>\n"
                    f"<i>{html.escape(result.get('verdict', ''))}</i>"
                )
                account_block = _format_account_html(result)
                if account_block:
                    hit_text += f"\n\n{account_block}"
                await update.message.reply_text(hit_text, parse_mode=ParseMode.HTML)

        summary = _format_summary_html(results)
        await status.edit_text(summary, parse_mode=ParseMode.HTML)

        if results:
            ts = int(time.time())
            await update.message.reply_document(
                document=InputFile(io.BytesIO(_build_results_file(results)), filename=f"bouygues_results_{ts}.txt"),
                caption="📄 Full results",
            )
            hits_zip = _build_hits_zip(results, items)
            if hits_zip:
                await update.message.reply_document(
                    document=InputFile(io.BytesIO(hits_zip), filename=f"bouygues_valid_{ts}.zip"),
                    caption="🔥 Valid cookie files",
                )
    except Exception as exc:
        logger.exception("Check failed")
        await status.edit_text(f"❌ Error: <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
    finally:
        _active_jobs.pop(uid, None)


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _guard_access(update):
        return
    doc: Document = update.message.document
    if doc.file_size and doc.file_size > MAX_FILE_BYTES:
        await update.message.reply_text(f"❌ File too large (max {MAX_FILE_BYTES // (1024 * 1024)} MB).")
        return

    filename = doc.file_name or "cookies.txt"
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext not in {"json", "txt", "zip"}:
        await update.message.reply_text("❌ Unsupported file type. Send .json, .txt, or .zip")
        return

    wait = await update.message.reply_text(f"📥 Downloading <code>{html.escape(filename)}</code>…", parse_mode=ParseMode.HTML)
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
        await tg_file.download_to_drive(tmp_path)
        with open(tmp_path, "rb") as f:
            raw = f.read()
        os.unlink(tmp_path)
    except Exception as exc:
        await wait.edit_text(f"❌ Download failed: <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
        return

    try:
        items = iter_cookie_files_from_bytes(raw, filename)
    except CookieFormatError as exc:
        await wait.edit_text(f"❌ Parse error: <code>{html.escape(str(exc))}</code>", parse_mode=ParseMode.HTML)
        return

    if len(items) > MAX_BATCH_FILES:
        items = items[:MAX_BATCH_FILES]
        await wait.edit_text(f"⚠️ Batch limited to first {MAX_BATCH_FILES} files.")
    else:
        await wait.delete()

    await _process_items(update, items, filename)


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _guard_access(update):
        return
    if not update.message or not update.message.text:
        return
    text = update.message.text.strip()
    if text.startswith("/"):
        return
    if len(text) < 20 or "=" not in text:
        await update.message.reply_text("Send a cookie file or paste cookie data (JSON / Netscape / header string).")
        return

    try:
        cookies = parse_cookies_text(text)
    except Exception as exc:
        await update.message.reply_text(f"❌ Could not parse cookies: {html.escape(str(exc))}", parse_mode=ParseMode.HTML)
        return

    await _process_items(update, [("pasted_cookies", cookies)], "pasted text")


def main() -> None:
    if not BOT_TOKEN or BOT_TOKEN == "YOUR_BOT_TOKEN_HERE":
        raise SystemExit("Set BOT_TOKEN at the top of bouygues_bot.py")

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("stop", cmd_stop))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))

    logger.info("Bouygues bot starting (owner=%s, proxy=%s)", OWNER_ID, "yes" if PROXY else "no")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
