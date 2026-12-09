"""Passive warnings in groups; no deletion, bans or external URL requests."""
import asyncio
import os
import logging
import time
from html import escape

from aiogram import Router, F
from aiogram.types import Message

from bot.services.text_analyzer import analyze_text
from bot.services.url_analyzer import analyze_url, extract_urls

router = Router(name="group_handler")

GROUP_THRESHOLD = 50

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
