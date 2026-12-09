
import asyncio
import os
import time
from html import escape
from aiogram import Router, F
from aiogram.types import Message

from bot.services.text_analyzer import analyze_text
from bot.services.url_analyzer import analyze_url, extract_urls


router = Router(name="group_handler")

GROUP_THRESHOLD = 50


def _format_group_response(result, url_results) -> str:
    max_score = result.score
    max_verdict = result.verdict
    top_signals = list(result.signals[:3])

    for u, r in url_results:
        if r.score > max_score:
            max_score = r.score
            max_verdict = r.verdict
            top_signals = list(r.signals[:3])

    emoji = {"low": "🟢", "medium": "🟡", "high": "🔴"}.get(max_verdict, "🟡")
    label = {"low": "Низкий риск", "medium": "Средний риск", "high": "Высокий риск"}.get(
        max_verdict, "Средний риск"
    )

    lines = [
        f"{emoji} <b>{label}</b> — оценка подозрительности: {max_score:.1f}/100",
        "━━━━━━━━━━━━",
    ]
    if top_signals:
        lines.append("<b>Найденные признаки:</b>")
        for sig in top_signals:
            lines.append(f"• {sig.reason}")
    else:
        lines.append("Известных признаков не найдено. Безопасность не подтверждена.")
    if max_score >= GROUP_THRESHOLD:
        lines.append("")
        lines.append("⚠️ Не переходите по ссылкам и не сообщайте коды/данные карты.")
    return "\n".join(lines)


@router.message(F.chat.type.in_({"group", "supergroup"}))
async def group_message(message: Message):
    if message.from_user is None or message.from_user.is_bot:
        return
    if not message.text or message.text.startswith("/"):
        return

    text = message.text.strip()
    if len(text) < 3 or len(text) > 4000:
        return

    result = analyze_text(text)
    urls = extract_urls(text)
    url_results = [(u, analyze_url(u, use_virustotal=True)) for u in urls[:3]]

    max_score = result.score
    for _, r in url_results:
        max_score = max(max_score, r.score)

    if max_score < GROUP_THRESHOLD:
        return

    try:
        await message.react(["🤔"])
    except Exception:
        pass
