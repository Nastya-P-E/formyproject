"""Passive warnings in groups; no deletion, bans or external URL requests."""
import asyncio
import os
import logging
import time
from html import escape

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError
from aiogram.types import Message, ReactionTypeEmoji

from bot.services.text_analyzer import analyze_text
from bot.services.url_analyzer import analyze_url, extract_urls

router = Router(name='group_handler')
router.message.filter(F.chat.type.in_({'group', 'supergroup'}))


def _threshold():
    try:
        value = float(os.getenv('GROUP_THRESHOLD', '75'))
    except ValueError:
        raise ValueError('GROUP_THRESHOLD должен быть числом от 60 до 100') from None
    if not 60 <= value <= 100:
        raise ValueError('GROUP_THRESHOLD должен быть числом от 60 до 100')
    return value


GROUP_THRESHOLD = _threshold()
MIN_WARNING_INTERVAL = 5.0
_last_warning = {}


def _analyze(text, entities):
    result = analyze_text(text)
    score, signals = result.score, result.signals
    urls = extract_urls(text)
    # Include links hidden behind Telegram text labels.
    for entity in entities:
        if entity.url and entity.url not in urls:
            urls.append(entity.url)
    for url in urls[:3]:
        try:
            r = analyze_url(url, use_virustotal=False)
        except ValueError:
            continue
        if r.score > score:
            score, signals = r.score, r.signals
    return score, signals


@router.message()
async def group_message(message: Message):
    if message.from_user is None or message.from_user.is_bot:
        return
    text = (message.text or message.caption or '').strip()
    if text.startswith('/') or not 3 <= len(text) <= 4000:
        return
    entities = message.entities if message.text else message.caption_entities
    score, signals = await asyncio.to_thread(_analyze, text, entities or [])
    if score < GROUP_THRESHOLD:
        return
    now = time.monotonic()
    if now - _last_warning.get(message.chat.id, float('-inf')) < MIN_WARNING_INTERVAL:
        return
    if len(_last_warning) >= 1024:
        _last_warning.pop(next(iter(_last_warning)))
    _last_warning[message.chat.id] = now
    if os.getenv('GROUP_REACTIONS', 'true').lower() == 'true':
        try:
            await message.react([ReactionTypeEmoji(emoji='🤔')])
        except TelegramAPIError as exc:
            logging.getLogger(__name__).warning('Group reaction failed in chat %s (%s); sending warning', message.chat.id, type(exc).__name__)
    lines = ['⚠️ <b>В сообщении есть признаки мошенничества</b>',
             f'Оценка подозрительности: {score:.1f}/100 (не вероятность)']
    lines.extend('• ' + escape(s.reason) for s in signals[:3])
    lines.append('Не переходите по подозрительным ссылкам и не сообщайте коды или данные карты. Проверьте отправителя другим способом.')
    lines.append('Проверка по правилам может ошибаться; безопасность остальных сообщений не подтверждена.')
    await message.reply('\n'.join(lines), parse_mode='HTML', disable_web_page_preview=True)
