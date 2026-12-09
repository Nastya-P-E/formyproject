import sys
import unittest
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch, AsyncMock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'бот'))
from aiogram import Bot, Dispatcher
from aiogram.types import Message,Update,Chat,User,MessageEntity,PhotoSize
from aiogram.exceptions import TelegramBadRequest
from bot.handlers import group_handler as groups, text_handler as private


class GroupTests(unittest.IsolatedAsyncioTestCase):
    async def test_routing_groups_and_private(self):
        # Routers are process-global: restore parent links after this dispatcher test.
        dp=Dispatcher()
        for router in (groups.router,private.router):
            router._parent_router=None
            dp.include_router(router)
        bot=Bot('123456789:'+'A'*35)
        replies=[]
        async def capture(self,text,**kwargs):replies.append(text)
        async def send(text=None,kind='group',is_bot=False,caption=None,entities=None,photo=None):
            replies.clear()
            msg=Message(message_id=1,date=datetime.now(timezone.utc),chat=Chat(id=42,type=kind),from_user=User(id=42,is_bot=is_bot,first_name='Test'),text=text,caption=caption,entities=entities,photo=photo)
            await dp.feed_update(bot,Update(update_id=1,message=msg))
            return list(replies)
        try:
            with patch.object(groups,'MIN_WARNING_INTERVAL',0), patch.object(Message,'reply',capture),patch.object(Message,'answer',capture),patch('requests.sessions.Session.request',side_effect=AssertionError('network')),patch.dict('os.environ',{'GROUP_REACTIONS':'false','VIRUSTOTAL_ENABLED':'true'}):
                self.assertEqual(await send('Привет! Как дела?'),[])
                self.assertEqual(await send('Срочно сдайте домашнюю работу сегодня'),[])
                self.assertEqual(await send('/start'),[])
                self.assertEqual(await send(None,photo=[PhotoSize(file_id='x',file_unique_id='x',width=1,height=1)]),[])
                bad='Мама я попал в беду срочно переведи денег на этот номер'
                for kind in ('group','supergroup'):
                    r=await send(bad,kind=kind)
                    self.assertEqual(len(r),1)
                    self.assertIn('признаки мошенничества',r[0])
                self.assertEqual(await send(bad,is_bot=True),[])
                self.assertEqual(await send('https://[broken'),[])
                self.assertEqual(len(await send(None,caption=bad)),1)
                hidden=[MessageEntity(type='text_link',offset=0,length=5,url='http://192.0.2.1/login/verify')]
                self.assertEqual(len(await send('Ссылка',entities=hidden)),1)
                r=await send('Привет! Как дела?',kind='private')
                self.assertEqual(len(r),1)
                self.assertIn('23.8',r[0])
        finally:
            await bot.session.close();await dp.storage.close()
            groups.router._parent_router=None;private.router._parent_router=None

    async def test_reaction_failure_does_not_hide_warning(self):
        msg=Message(message_id=1,date=datetime.now(timezone.utc),chat=Chat(id=42,type='group'),from_user=User(id=42,is_bot=False,first_name='Test'),text='Мама я попал в беду срочно переведи денег на этот номер')
        with patch.object(groups,'MIN_WARNING_INTERVAL',0),patch.dict('os.environ',{'GROUP_REACTIONS':'true'}),patch.object(Message,'react',new=AsyncMock(side_effect=TelegramBadRequest(method='test',message='disabled'))),patch.object(Message,'reply',new=AsyncMock()) as reply:
            await groups.group_message(msg)
            reply.assert_awaited_once()

    async def test_warnings_are_rate_limited(self):
        groups._last_warning.clear()
        msg=Message(message_id=1,date=datetime.now(timezone.utc),chat=Chat(id=999,type='group'),from_user=User(id=42,is_bot=False,first_name='Test'),text='Мама я попал в беду срочно переведи денег на этот номер')
        with patch.dict('os.environ',{'GROUP_REACTIONS':'false'}),patch.object(Message,'reply',new=AsyncMock()) as reply:
            await groups.group_message(msg)
            await groups.group_message(msg)
            reply.assert_awaited_once()
        groups._last_warning.clear()

    async def test_default_reaction_precedes_warning(self):
        events=[]
        async def react(self,reactions):
            self_test.assertEqual(reactions[0].emoji,'🤔')
            events.append('reaction')
        async def reply(self,*args,**kwargs):events.append('warning')
        self_test=self
        msg=Message(message_id=1,date=datetime.now(timezone.utc),chat=Chat(id=998,type='group'),from_user=User(id=42,is_bot=False,first_name='Test'),text='Мама я попал в беду срочно переведи денег на этот номер')
        with patch.dict('os.environ',{},clear=True),patch.object(Message,'react',react),patch.object(Message,'reply',reply):
            await groups.group_message(msg)
        self.assertEqual(events,['reaction','warning'])
