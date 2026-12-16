#!/usr/bin/env python3
"""READ-ONLY trial: would an OLX "delivery / order" rule catch real phishing?

OLX is not a monitored brand (too many legitimate olx.* sites). This trial looks at
urlscan.io host names that start a label with "olx" and reports two variants:

  A  olx + a delivery/order/payment word + a Bulgarian element (bg, bulgaria)
  B  olx + a delivery/order/payment word (no Bulgarian element needed)

Run directly, it NEVER writes to feed/:   python detection/olx_trial.py --days 30

Variant A is also used by detectopod.py (detector_hits) on every run.
"""

import argparse
import datetime
import json
import os
import re
import sys

import requests

from feedlib import FalsePositives, load_json_list, normalize_domain

OLX_RE = re.compile(r'(^|[.\-])olx')
TERM_RE = re.compile(r'deliver|dostav|order|poruch|ship|pay|plat|receive|poluch|courier|kurier|parcel'
                     r'|pratk|refund|sell|safe|secure|confirm|verif')
BG_RE = re.compile(r'bg|bulgar')
# Legitimate OLX country sites (olx.bg, olx.pl, olx.com.br ...) and everything under them.
OFFICIAL_APEXES = ('olx.bg', 'olx.pl', 'olx.ro', 'olx.pt', 'olx.ua', 'olx.kz', 'olx.uz', 'olx.ba',
                   'olx.com.br', 'olx.in', 'olx.com', 'olx.co.id', 'olx.com.pk')


def is_official(domain):
    labels = normalize_domain(domain).split('.')
    return labels[-2:-1] == ['olx'] or (len(labels) >= 3 and labels[-3] == 'olx' and labels[-2] in ('com', 'co'))


def classify(domain):
    """'A', 'B' or None (see module docstring)."""
    d = normalize_domain(domain)
    if not d or is_official(d) or not OLX_RE.search(d) or not TERM_RE.search(d):
        return None
    # the Bulgarian element must come from the rest of the name, not from "olx" itself
    return 'A' if BG_RE.search(d.replace('olx', '')) else 'B'


RULE_A = 'olx: delivery/order word + bg in name'


def detector_hits(api_key, days=30):
    """Variant A hosts from urlscan.io, for detectopod.py."""
    hits = []
    for domain, info in urlscan_hosts(api_key, days).items():
        if classify(domain) == 'A':
            hits.append({'domain': domain, 'url': info['url'], 'rule': RULE_A, 'keywords': ['olx'],
                         'source': 'urlscan.io-olx',
                         'analysis': f'OLX-themed host name with a delivery/order word and a Bulgarian element ({RULE_A})'})
    return hits


def urlscan_hosts(api_key, days):
    since = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    official = ' OR '.join(f'page.apexDomain:{a}' for a in OFFICIAL_APEXES)
    resp = requests.get('https://urlscan.io/api/v1/search/', headers={'API-Key': api_key},
                        params={'q': f'page.domain:*olx* AND NOT ({official}) AND date:>{since}', 'size': 1000},
                        timeout=60)
    if resp.status_code != 200:
        raise RuntimeError(f'urlscan returned {resp.status_code}: {resp.text[:200]}')
    hosts = {}
    for r in resp.json().get('results', []):
        page = r.get('page', {})
        d = normalize_domain(page.get('domain', ''))
        if d:
            hosts.setdefault(d, {'time': r.get('task', {}).get('time', ''), 'url': page.get('url', '')})
    return hosts


def report(hosts, feed, fps):
    known = {normalize_domain(e['domain']) for e in feed}
    rows = []
    for d in sorted(hosts):
        cls = classify(d)
        if cls:
            rows.append({'domain': d, 'variant': cls, 'in_feed': d in known, 'false_positive': d in fps,
                         'first_seen': hosts[d]['time'][:10], 'url': hosts[d]['url']})
    return rows


def main():
    parser = argparse.ArgumentParser(description='Read-only OLX rule trial')
    parser.add_argument('--feed-file', default='feed/phishing_feed.json')
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--report', default='olx_report.json')
    args = parser.parse_args()
    api_key = os.environ.get('URLSCAN_API_KEY')
    if not api_key:
        sys.exit('URLSCAN_API_KEY is not set')

    feed = load_json_list(args.feed_file)
    fps = FalsePositives.load(os.path.join(os.path.dirname(args.feed_file), 'false_positives.json'))
    hosts = urlscan_hosts(api_key, args.days)
    rows = report(hosts, feed, fps)
    print(f'{len(hosts)} olx-like host(s) on urlscan in the last {args.days} days. The feed is NOT modified.\n')
    for variant, title in (('A', 'A: olx + delivery/order word + bg element'),
                           ('B', 'B only: olx + delivery/order word, NO bg element')):
        group = [r for r in rows if r['variant'] == variant]
        print(f'== {title}: {len(group)}')
        for r in group:
            tag = ' [in feed]' if r['in_feed'] else (' [false positive]' if r['false_positive'] else '')
            print(f"   {r['domain']:46} {r['first_seen']:10} {r['url'][:70]}{tag}")
    a = sum(1 for r in rows if r['variant'] == 'A')
    print(f'\nVariant A would match {a}; variant B would match {len(rows)} (A + {len(rows) - a} without a bg element).')
    with open(args.report, 'w') as f:
        json.dump(rows, f, indent=2)


if __name__ == '__main__':
    main()
