#!/usr/bin/env python3
"""Single-zone Cloudflare list worker. Defaults to a local preview, with no CF traffic."""
from __future__ import annotations
import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from waf_sync import http_request, SyncError

SOURCE = 'http://127.0.0.1:9090/api/v1/iocs?host=wunkeng.com&active=true&min_tier=T4&limit=1000'
NAME = 'miragegate_t4_wunkeng'
COMMENT = 'MirageGate wunkeng.com staging T4 v1'
API = 'https://api.cloudflare.com/client/v4'
ROOT = Path('/var/lib/miragegate-waf')
LIMIT = 50


class Halt(Exception):
    """Do not modify or accept the list until the condition is resolved."""


def require(condition, reason):
    if not condition:
        raise Halt(reason)


def valid_id(value):
    return isinstance(value, str) and bool(re.fullmatch('[a-f0-9]{32}', value))


def parse_time(value):
    return dt.datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()


def select(payload, now, cfg):
    rows = payload.get('iocs')
    require(isinstance(rows, list) and payload.get('count') == len(rows) < 1000, 'partial-source')
    trusted = [ipaddress.ip_network(c) for c in cfg['protected']]
    require(bool(trusted), 'missing-protected-networks')
    out = {}
    alerts = 0
    for row in rows:
        require(row.get('active') is True and row.get('tier') == 'T4' and
                row.get('host') == 'wunkeng.com', 'unexpected-source')
        ip = ipaddress.ip_address(row['ip'])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, 'ipv4_mapped', None):
            continue
        if any(ip in network for network in trusted):
            continue
        event = row.get('last_escalation') or {}
        evidence = row.get('evidence') or {}
        if evidence.get('ip_floor_only') is not False or event.get('to') != 'T4':
            continue
        if event.get('host') != 'wunkeng.com' or not event.get('uri','').startswith('/staging/'):
            continue
        if not {'pivot_attempt','exploit_attempt'}.intersection(event.get('signals',[])):
            continue
        if row.get('client_class') in ('crawler','verified_bot','search_engine'):
            continue
        when = parse_time(event['at'])
        if now-300 <= when <= now:
            alerts += 1
        # Expire on evidence time, never extend on a repeat poll or ordinary traffic.
        # Leave one polling period of headroom before the one-hour target.
        if when < cfg['since'] or not 0 <= now-when < 3300:
            continue
        if 90 <= row['confidence'] <= 99:
            out[str(ip)] = int(when)
    require(alerts <= 5, 't4-surge')
    require(len(out) <= LIMIT, 'capacity')
    return out


def read_source(token):
    code, raw = http_request('GET', SOURCE, headers={'Authorization':'Bearer '+token}, timeout=5)
    require(code==200 and len(raw)<(2<<20), 'source-size')
    return json.loads(raw)


class Lists:
    def __init__(self, cfg):
        require(valid_id(cfg['account']) and valid_id(cfg['list_id']), 'invalid-target')
        self.base = API+'/accounts/'+cfg['account']+'/rules/lists'
        self.path = '/'+cfg['list_id']
        self.headers = {'Authorization':'Bearer '+cfg['token'], 'Content-Type':'application/json'}

    def api(self, path, data=None):
        body = None if data is None else json.dumps(data).encode()
        code, raw = http_request('GET' if body is None else 'PUT', self.base+path,
                                 headers=self.headers, body=body, timeout=5)
        reply = json.loads(raw)
        require(200<=code<300 and reply.get('success') is True and 'result' in reply, 'cf-error')
        return reply

    def current(self):
        meta = self.api(self.path)['result']
        require(meta.get('name') == NAME and meta.get('kind')=='ip' and
                meta.get('id') == self.path[1:] and meta.get('num_referencing_filters') in (0,1),
                'wrong-or-shared-list')
        require(0<=meta['num_items']<=LIMIT, 'list-capacity')
        result = self.api(self.path+'/items?per_page=100')
        items = result['result']
        require(isinstance(items,list) and len(items)==meta['num_items'] and not
                ((result.get('result_info') or {}).get('cursors') or {}).get('after'), 'partial-list')
        require(all(x.get('comment')==COMMENT for x in items), 'foreign-entries')
        return {str(ipaddress.ip_address(x['ip'])) for x in items}

    def replace(self, target):
        entries = [{'ip':ip, 'comment':COMMENT} for ip in sorted(target)]
        op = self.api(self.path+'/items', entries)['result']['operation_id']
        require(valid_id(op), 'missing-operation')
        for wait in (1,2,3,4,5):
            time.sleep(wait)
            status = self.api('/bulk_operations/'+op)['result']['status']
            if status=='completed':
                require(self.current()==target, 'readback-mismatch')
                return
            require(status in ('pending','running'), 'update-failed')
        raise Halt('operation-timeout')


def save(name, data):
    path=ROOT/name
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data,sort_keys=True)+'\n')
    tmp.replace(path)


def load(name, default):
    path=ROOT/name
    return json.loads(path.read_text()) if path.exists() else default


def reconcile(target, actual, previous, now):
    require(actual==set(previous), 'unexpected-list-drift')
    additions = target.keys()-actual
    removals = actual-target.keys()
    require(len(additions)<=5 and len(target)<=LIMIT, 'too-many-additions')
    # An incomplete/empty feed must not clear fresh entries. Normal expiry may clear all.
    if not target or len(removals)>5:
        require(all(now-previous[ip]>=3300 for ip in removals), 'unexpected-removals')
    return len(additions), len(removals)


def tick(live):
    now = int(time.time())
    status = load('status.json', {})
    if status.get('live') != live:
        status = dict(live=live,success=0,failure=0,added=0,removed=0,errors=0,last_ok=0,count=0)
    status.update(ts=now,halt=False,new=0,reason='')
    try:
        folder=Path(os.environ['CREDENTIALS_DIRECTORY'])
        cfg=json.loads((folder/'config').read_text())
        token=(folder/'ioc').read_text().strip()
        require(bool(token), 'no-source-credential')
        target=select(read_source(token), now, cfg)
        status['new']=len(target.keys()-load('live.json' if live else 'preview.json',{}).keys())
        if live:
            require(cfg.get('live') is True and cfg.get('host')=='wunkeng.com', 'disabled')
            cf=Lists(cfg)
            previous=load('live.json',{})
            actual=cf.current()
            add, remove=reconcile(target,actual,previous,now)
            if add or remove:
                require(cf.current()==actual, 'concurrent-edit')
                cf.replace(set(target))
            save('live.json',target)
            status['added']+=add
            status['removed']+=remove
        else:
            save('preview.json',target)
        status.update(errors=0,last_ok=now,count=len(target),success=status['success']+1)
    except Exception as exc:
        # Never publish raw HTTP errors, IPs, tokens or remote response bodies.
        status['failure']+=1
        status['errors']+=1
        reason=str(exc) if isinstance(exc,Halt) else type(exc).__name__
        if isinstance(exc,SyncError):
            match=re.search(r' -> HTTP (\d{3}):',str(exc))
            if match:
                reason='HTTP-'+match[1]
        status.update(reason=reason,halt=isinstance(exc,Halt) or reason in ('HTTP-401','HTTP-403','HTTP-429'))
    save('status.json',status)
    print(json.dumps(status,sort_keys=True))
    return 1 if status['errors'] else 0


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true')
    sys.exit(tick(parser.parse_args().live))
