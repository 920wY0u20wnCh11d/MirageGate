"""No network calls. Test the guarded worker with synthetic state."""
import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import waf_guard as w


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.now=1797475800
        self.cfg=dict(protected=['1.1.1.1','104.16.0.0/13'],since=self.now-5000,
                      account='a'*32,list_id='b'*32,token='dummy')
        self.item=dict(ip='8.8.8.8',active=True,host='wunkeng.com',tier='T4',confidence=90,
            evidence={'ip_floor_only':False},last_escalation={
                'host':'wunkeng.com','uri':'/staging/x','to':'T4','signals':['pivot_attempt'],
                'at':dt.datetime.fromtimestamp(self.now-50,dt.timezone.utc).isoformat()})

    def choose(self,*rows):
        return w.select({'iocs':list(rows),'count':len(rows)},self.now,self.cfg)

    def test_source(self):
        self.assertEqual(self.choose(self.item),{'8.8.8.8':self.now-50})
        for ip in ['127.0.0.1','1.1.1.1','192.0.2.1','104.16.0.4','::1','::ffff:8.8.8.8']:
            self.assertFalse(self.choose(dict(self.item,ip=ip)))
        for kw in [dict(confidence=89),dict(evidence={}),dict(evidence={'ip_floor_only':True}),
                   dict(client_class='verified_bot')]:
            self.assertFalse(self.choose(dict(self.item,**kw)))
        for kw in [dict(uri='/info/'),dict(host='other'),dict(signals=[]),
                   dict(at='2020-01-01T00:00:00Z')]:
            self.assertFalse(self.choose(dict(self.item,last_escalation=dict(self.item['last_escalation'],**kw))))

    def test_halt(self):
        for kw in [dict(tier='T3'),dict(active=False),dict(host='other')]:
            with self.assertRaises(w.Halt):
                self.choose(dict(self.item,**kw))
        for rows in [[self.item]*6,[self.item]*1000]:
            with self.assertRaises(w.Halt):
                self.choose(*rows)
        with self.assertRaises(w.Halt):
            w.select({'count':1,'iocs':[]},self.now,self.cfg)

    def test_reconcile(self):
        for target,actual,prev in [({}, {'a'},{}),({}, {'a'},{'a':self.now}),
                                   ({str(i):1 for i in range(6)},set(),{})]:
            with self.assertRaises(w.Halt):
                w.reconcile(target,actual,prev,self.now)
        self.assertEqual(w.reconcile({}, {'a'},{'a':self.now-3301},self.now),(0,1))

    def test_reject_foreign(self):
        cf=w.Lists(self.cfg)
        meta=dict(name=w.NAME,kind='ip',num_items=1,id='b'*32,num_referencing_filters=1)
        for entry in [dict(meta,name='other'),dict(meta,num_referencing_filters=2),meta]:
            with patch.object(cf,'api',side_effect=[dict(result=entry),dict(result=[{'comment':'foreign'}])]):
                with self.assertRaises(w.Halt):
                    cf.current()

    @patch('time.sleep')
    def test_operation(self,_):
        cf=w.Lists(self.cfg)
        for status,actual in [('completed',set()),('failed',{'a'}),('completed',{'a'})]:
            with patch.object(cf,'api',side_effect=[dict(result={'operation_id':'c'*32}),
                  dict(result={'status':'pending'}),dict(result={'status':status})]),patch.object(cf,'current',return_value=actual):
                if actual and status=='completed':
                    cf.replace({'a'})
                else:
                    with self.assertRaises(w.Halt):
                        cf.replace({'a'})

    def test_no_live_call(self):
        with tempfile.TemporaryDirectory() as t,patch.object(w,'ROOT',Path(t)),patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':t}):
            Path(t,'ioc').write_text('dummy')
            Path(t,'config').write_text(json.dumps(self.cfg))
            with patch.object(w,'read_source',return_value=dict(iocs=[],count=0)),patch.object(w,'Lists') as cf:
                self.assertEqual(w.tick(False),0)
                self.assertEqual(w.tick(True),1)
                cf.assert_not_called()
            with patch.object(w,'read_source',side_effect=w.SyncError('GET x -> HTTP 429: secret')):
                self.assertEqual(w.tick(False),1)
                state=Path(t,'status.json').read_text()
                self.assertNotIn('secret',state)
                self.assertIn('HTTP-429',state)


if __name__=='__main__':
    unittest.main()
