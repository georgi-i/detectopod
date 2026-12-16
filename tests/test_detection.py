"""Offline tests: python -m unittest discover -s tests  (run from the repo root)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'detection'))
os.environ.setdefault('URLSCAN_API_KEY', 'x')

import detectopod  # noqa: E402
import feedlib  # noqa: E402
import llm_analyzer  # noqa: E402
import rules  # noqa: E402
import siblings  # noqa: E402
import campaigns  # noqa: E402
import olx_trial  # noqa: E402


class FalsePositiveMatching(unittest.TestCase):
    def setUp(self):
        self.fp = feedlib.FalsePositives([
            {'domain': 'tollpass.xyz', 'subdomains': True},
            {'domain': 'exact.top'},
        ])

    def test_subtree(self):
        for d in ['tollpass.xyz', 'www.tollpass.xyz', 'test.tollpass.xyz',
                  'www.ucntbtest.tollpass.xyz', 'A.B.TollPass.xyz.']:
            self.assertIn(d, self.fp)

    def test_exact_only(self):
        self.assertIn('www.exact.top', self.fp)
        self.assertNotIn('sub.exact.top', self.fp)

    def test_unrelated(self):
        self.assertNotIn('tollpass.klgf.cam', self.fp)
        self.assertNotIn('nottollpass.xyz', self.fp)
        self.assertNotIn('xyz', self.fp)


class ScanEndToEnd(unittest.TestCase):
    def test_fp_dev_and_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = os.path.join(tmp, 'phishing_feed.json')
            fpf = os.path.join(tmp, 'false_positives.json')
            json.dump([{'domain': 'mvrbg.sbs', 'score': 100}], open(feed, 'w'))
            json.dump([{'domain': 'tollpass.xyz', 'subdomains': True}], open(fpf, 'w'))

            domains = ['test.tollpass.xyz', 'www.dev.tollpass.xyz',   # false positive
                       'dev.tollpass.klgf.cam',                      # dev host
                       'www.mvrbg.sbs',                              # already in feed (www dup)
                       'tollpass.klgf.cam', 'www.tollpass.klgf.cam']  # new, listed twice
            detectopod.query_urlscan = lambda kw, max_results=0: [
                {'domain': d, 'source': 'urlscan.io'} for d in domains]
            detectopod.query_urlscan_recent = lambda **kw: []
            detectopod.query_urlscan_paths = lambda **kw: []
            detectopod.campaigns.detector_hits = lambda *a, **kw: []
            detectopod.olx_trial.detector_hits = lambda *a, **kw: []
            detectopod.OUTPUT_FILE = feed
            feedlib.FALSE_POSITIVES_FILE = fpf
            detectopod.time.sleep = lambda s: None

            detectopod.scan_domains(sources=['urlscan'])

            with open(feed) as f:
                result = json.load(f)
            self.assertEqual([e['domain'] for e in result], ['mvrbg.sbs', 'tollpass.klgf.cam'])
            self.assertEqual(result[1]['keywords'], ['tollpass'])


class ExtractDomains(unittest.TestCase):
    def test_sources_dedupe_and_url_fallback(self):
        results = [
            {'page': {'domain': 'a.top', 'url': 'http://a.top/x'}, 'task': {'time': 't1'}},
            {'page': {'domain': 'a.top'}},                                  # duplicate
            {'task': {'domain': 'b.top'}},                                  # task fallback
            {'page': {'url': 'https://c.top/login'}},                       # url fallback
            {'page': {}},                                                   # nothing usable
        ]
        out = detectopod.extract_domains(results, set(), 'urlscan.io-.top')
        self.assertEqual([d['domain'] for d in out], ['a.top', 'b.top', 'c.top'])
        self.assertEqual(out[0]['source'], 'urlscan.io-.top')
        self.assertEqual(out[0]['scan_time'], 't1')


class LlmParsing(unittest.TestCase):
    a = llm_analyzer.GeminiAnalyzer('k')

    def test_valid(self):
        r = self.a._parse_response('{"threat_level":"high","confidence":"97","decision":"block"}')
        self.assertEqual(r, {'threat_level': 'HIGH', 'decision': 'BLOCK', 'confidence': 97})

    def test_fenced(self):
        r = self.a._parse_response('```json\n{"threat_level":"LOW","confidence":80,"decision":"FALSE_POSITIVE"}\n```')
        self.assertEqual(r['decision'], 'FALSE_POSITIVE')

    def test_unusable(self):
        for bad in ['', 'Based on the provided rules and domain details',
                    '{"threat_level":"HIGH"', '{"threat_level":"HIGH","decision":"MAYBE"}']:
            self.assertIsNone(self.a._parse_response(bad))


class RuleBasedTriage(unittest.TestCase):
    def test_certain_phishing(self):
        for d in ['speedy.bg-iw.qpon', 'econt.bg-g63829.cfd', 'econt-bg.an537294.sbs', 'bgpost-bga.life',
                  'mvrbg.cam', 'gav.mvrbg.cam', 'mvr-bg.cfd', 'www.mvrbg.sbs', 'mvr-gov-mk.shop',
                  'e-uslugicye.top', 'tollpass.klgf.cam', 'tollpassapp.top', 'tollpassss.cc',
                  'econt.png4kx.icu']:
            self.assertIsNotNone(rules.rule_based_decision(d), d)

    def test_left_to_the_llm(self):
        for d in ['fxktmvrbgsblq.top',            # mvrbg buried inside a random string
                  'tollpass.online', 'tollpass.icu', 'econt.shop', 'bgpost.one',   # apex domains
                  'speedy-glass.cfd', 'speedy-delivery.online',
                  'test.tollpass.klgf.cam', 'dev.mvrbg.cam',   # dev/test hosts are never auto-blocked
                  'e-uslugi.mvr.bg', 'tollpass.bg', 'mvr.qdoz.cam']:
            self.assertIsNone(rules.rule_based_decision(d), d)

    def test_never_matches_the_reviewed_false_positives(self):
        path = os.path.join(os.path.dirname(__file__), '..', 'feed', 'false_positives.json')
        with open(path) as f:
            for entry in json.load(f):
                self.assertIsNone(rules.rule_based_decision(entry['domain']), entry['domain'])


class FakeResponse:
    def __init__(self, status, body=None, text=''):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        return self._body


def ok_body(decision='BLOCK'):
    content = json.dumps({'threat_level': 'HIGH', 'confidence': 90, 'indicators': [], 'decision': decision})
    return {'choices': [{'message': {'content': content}, 'finish_reason': 'stop'}]}


class RateLimitHandling(unittest.TestCase):
    def setUp(self):
        self.sleeps = []
        self._sleep, self._post, self._interval = (llm_analyzer.time.sleep, llm_analyzer.requests.post,
                                                   llm_analyzer.MIN_REQUEST_INTERVAL)
        llm_analyzer.time.sleep = self.sleeps.append
        llm_analyzer.MIN_REQUEST_INTERVAL = 0

    def tearDown(self):
        llm_analyzer.time.sleep, llm_analyzer.requests.post = self._sleep, self._post
        llm_analyzer.MIN_REQUEST_INTERVAL = self._interval

    def run_analyzer(self, responses):
        calls = []

        def post(url, headers, json, timeout):
            calls.append(json['model'])
            return responses[len(calls) - 1]
        llm_analyzer.requests.post = post
        return llm_analyzer.GeminiAnalyzer('k').analyze_domain('x.top', 100, [], {}), calls

    def test_429_falls_through_to_the_other_model_without_sleeping(self):
        result, calls = self.run_analyzer([FakeResponse(429, text='quota'), FakeResponse(200, ok_body())])
        self.assertEqual(calls, [llm_analyzer.MODEL, llm_analyzer.MODEL_FALLBACK])
        self.assertEqual(result['model'], llm_analyzer.MODEL_FALLBACK)
        self.assertEqual(self.sleeps, [])

    def test_both_models_limited_cools_down_once_then_gives_up(self):
        result, calls = self.run_analyzer([FakeResponse(429, text='quota')] * 4)
        self.assertIsNone(result)
        self.assertEqual(len(calls), 4)                      # 2 models x 2 rounds
        self.assertEqual(self.sleeps, [llm_analyzer.RATE_LIMIT_COOLDOWN])


class MainWithRules(unittest.TestCase):
    def test_rule_hits_are_free_and_llm_budget_applies_to_the_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = os.path.join(tmp, 'phishing_feed.json')
            domains = ['mvrbg.cam', 'tollpass.klgf.cam',                      # rules
                       'speedy-delivery.online', 'econt.shop', 'bgpost.one']  # LLM
            with open(feed, 'w') as f:
                json.dump([{'domain': d, 'score': 100, 'detected_at': '2999-01-01T00:00:00'} for d in domains], f)
            with open(os.path.join(tmp, 'false_positives.json'), 'w') as f:
                json.dump([], f)

            asked = []

            def fake(self, domain, score, kw, entry):
                asked.append(domain)
                return {'analysis': '{}', 'model': 'm', 'timestamp': 't', 'threat_level': 'HIGH',
                        'confidence': 9, 'decision': 'BLOCK'}
            original = llm_analyzer.GeminiAnalyzer.analyze_domain
            llm_analyzer.GeminiAnalyzer.analyze_domain = fake
            os.environ['GEMINI_API_KEY'] = 'x'
            argv, sys.argv = sys.argv, ['x', '--days', '400', '--max-analyze', '2', '--feed-file', feed]
            try:
                llm_analyzer.main()
            finally:
                llm_analyzer.GeminiAnalyzer.analyze_domain, sys.argv = original, argv

            self.assertEqual(len(asked), 2)                      # budget of 2 applies to LLM domains only
            with open(feed) as f:
                result = {e['domain']: e.get('llm_analysis') for e in json.load(f)}
            self.assertEqual(result['mvrbg.cam']['model'], 'rule-based')
            self.assertEqual(result['tollpass.klgf.cam']['model'], 'rule-based')
            self.assertEqual(sum(1 for v in result.values() if v is None), 1)   # one left for next run


class SiblingLookup(unittest.TestCase):
    def test_registrable_domain_eligibility(self):
        self.assertEqual(siblings.registrable_domain('econt.order401-20.shop'), 'order401-20.shop')
        self.assertEqual(siblings.registrable_domain('www.mvrbg.sbs'), 'mvrbg.sbs')
        for d in ['mytollpass.pages.dev',      # free hosting: sibling = unrelated tenant
                  'econt.eu.cc',               # shared sub-domain provider
                  'example.com',               # not a risky TLD
                  'localhost']:
            self.assertIsNone(siblings.registrable_domain(d), d)

    def test_pick_targets_explicit_first_then_recent(self):
        feed = [{'domain': 'a.old.top', 'detected_at': '2026-01-01'},
                {'domain': 'econt.new.shop', 'detected_at': '2026-10-01'},
                {'domain': 'x.pages.dev', 'detected_at': '2026-10-02'}]
        self.assertEqual(siblings.pick_targets(feed, ['order401-20.shop'], 3),
                         ['order401-20.shop', 'new.shop', 'old.top'])
        self.assertEqual(siblings.pick_targets(feed, ['order401-20.shop'], 1), ['order401-20.shop'])

    def test_analyse_filters_known_fp_dev_and_flags_shared_providers(self):
        feed = [{'domain': 'econt.order401-20.shop'}]
        fps = feedlib.FalsePositives([{'domain': 'fp.order401-20.shop'}])
        hosts = {'econt.order401-20.shop': {}, 'olx.order401-20.shop': {'time': 't', 'url': 'u'},
                 'fp.order401-20.shop': {}, 'dev.order401-20.shop': {}, 'speedy.order401-20.shop': {}}
        big = {f'h{i}.shared.top': {} for i in range(siblings.MAX_SIBLINGS + 1)}
        out = siblings.analyse(['order401-20.shop', 'shared.top'], feed, fps,
                               lambda apex: hosts if apex == 'order401-20.shop' else big)
        self.assertEqual([n['host'] for n in out[0]['new']], ['olx.order401-20.shop', 'speedy.order401-20.shop'])
        self.assertFalse([n for n in out[0]['new'] if n['host'].startswith('olx')][0]['brand_keyword'])
        self.assertTrue(out[1]['too_many'])
        self.assertEqual(out[1]['new'], [])

    def test_main_never_modifies_the_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = os.path.join(tmp, 'phishing_feed.json')
            with open(feed, 'w') as f:
                json.dump([{'domain': 'econt.order401-20.shop', 'detected_at': '2026-10-26'}], f)
            with open(os.path.join(tmp, 'false_positives.json'), 'w') as f:
                json.dump([], f)
            before = open(feed).read()
            original = siblings.search_apex
            siblings.search_apex = lambda session, apex, key: {'olx.order401-20.shop': {'time': 't', 'url': 'u'}}
            siblings.time.sleep = lambda s: None
            os.environ['URLSCAN_API_KEY'] = 'x'
            argv, sys.argv = sys.argv, ['x', '--feed-file', feed, '--report', os.path.join(tmp, 'r.json')]
            try:
                siblings.main()
            finally:
                siblings.search_apex, sys.argv = original, argv
            self.assertEqual(open(feed).read(), before)
            with open(os.path.join(tmp, 'r.json')) as f:
                self.assertEqual(json.load(f)[0]['new'][0]['host'], 'olx.order401-20.shop')


class EurovisionCampaign(unittest.TestCase):
    def test_names(self):
        for d in ['euro-vision.is', 'eurovision2027-tickets.com', 'evroviziya-bilet.shop', 'eurovizija.bg',
                  'burgas2027.live', 'esc2027.org', 'eurovison.top']:
            self.assertTrue(campaigns.matches_name(d), d)
        for d in ['neurovision.de', 'econt.bg', 'tollpass.icu']:
            self.assertFalse(campaigns.matches_name(d), d)

    def test_allowlist_covers_subdomains(self):
        self.assertEqual(campaigns.classify('tickets.eurovision.tv', ''), 'allowlisted')
        self.assertEqual(campaigns.classify('eurovision.com', 'https://eurovision.com/tickets/bg/'), 'allowlisted')
        self.assertEqual(campaigns.classify('www.eurovision2027.bg', 'https://eurovision2027.bg/bg/'), 'allowlisted')
        self.assertEqual(campaigns.classify('euro-vision.is', 'https://euro-vision.is/bg/'), 'block (name + /bg)')
        self.assertEqual(campaigns.classify('eurovision.tv.evil.top', ''), 'llm review (name only)')

    def test_bg_url(self):
        self.assertTrue(campaigns.is_bg_url('https://euro-vision.is/bg/shows/semi-final-1-live'))
        self.assertTrue(campaigns.is_bg_url('https://x.top/?lang=bg'))
        self.assertFalse(campaigns.is_bg_url('https://x.top/bgpost'))
        self.assertEqual(campaigns.classify('euro-vision.is', 'https://euro-vision.is/bg/'), 'block (name + /bg)')

    def test_strong_signal(self):
        flagged = {'euro-vision.is': {'https://euro-vision.is/bg/shows/semi-final-1-live'},
                   'posti-burgas27.com': set(), 'eurovision2027tickets.com': set(),
                   'biglietti-burgas27.com': set(), 'tickets-burgas27.com': set(), 'burgas-2027-bilet.top': set()}
        for d, urls in flagged.items():
            self.assertIsNotNone(campaigns.strong_signal(d, urls), d)
        self.assertEqual(campaigns.strong_signal('euro-vision.is', {'https://euro-vision.is/bg/x'})[1],
                         'https://euro-vision.is/bg/x')
        quiet = {'eurovisionworld.com': {'https://eurovisionworld.com/bg/'},        # allowlisted fan site
                 'eurovision2027.bg': {'https://eurovision2027.bg/bg/'},            # BNT
                 'tickets.eurovision.com': set(),                                  # official sale
                 'eurovision-addict.blogspot.com': {'https://eurovision-addict.blogspot.com/bg/'},
                 'eurovision-song-reviews.com': set(),                             # name only
                 'neurovision-tickets.com': set(), 'tickets.bg': set()}            # no Eurovision name
        for d, urls in quiet.items():
            self.assertIsNone(campaigns.strong_signal(d, urls), d)

    def test_expires(self):
        self.assertTrue(campaigns.is_active(campaigns.datetime.date(2027, 5, 31)))
        self.assertFalse(campaigns.is_active(campaigns.datetime.date(2027, 6, 1)))

    def test_parse_crtsh_recent_only_and_wildcards(self):
        today = campaigns.datetime.date(2026, 11, 8)
        entries = [{'name_value': '*.euro-vision.is\neuro-vision.is', 'not_before': '2026-11-04T10:00:00'},
                   {'name_value': 'old-eurovision.com', 'not_before': '2025-01-01T00:00:00'},
                   {'name_value': 'bad', 'not_before': 'garbage'}]
        out = campaigns.parse_crtsh(entries, 14, today)
        self.assertEqual(sorted(out), ['euro-vision.is'])
        self.assertEqual(out['euro-vision.is']['first_seen'], '2026-11-04')

    def test_report_uses_url_then_probe_and_skips_false_positives(self):
        cands = {'euro-vision.is': {'sources': {'urlscan'}, 'urls': {'https://euro-vision.is/bg/x'}, 'first_seen': 't'},
                 'evrovizia.top': {'sources': {'crt.sh'}, 'urls': set(), 'first_seen': '2026-11-01'},
                 'esc2027.org': {'sources': {'crt.sh'}, 'urls': set(), 'first_seen': '2026-11-01'},
                 'fan.eurovision.tv': {'sources': {'crt.sh'}, 'urls': set(), 'first_seen': ''}}
        probed = []

        def prober(d):
            probed.append(d)
            return 'https://evrovizia.top/bg/' if d == 'evrovizia.top' else ''
        fps = feedlib.FalsePositives([{'domain': 'esc2027.org'}])
        rows = {r['domain']: r for r in campaigns.build_report(cands, [{'domain': 'euro-vision.is'}], fps, prober)}
        self.assertEqual(rows['euro-vision.is']['class'], 'block (name + /bg)')
        self.assertTrue(rows['euro-vision.is']['in_feed'])
        self.assertEqual(rows['evrovizia.top']['class'], 'block (name + /bg)')
        self.assertEqual(rows['fan.eurovision.tv']['class'], 'allowlisted')
        self.assertNotIn('esc2027.org', rows)
        self.assertEqual(probed, ['evrovizia.top'])    # no probe when a /bg URL is known or allowlisted

    def test_main_never_modifies_the_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = os.path.join(tmp, 'phishing_feed.json')
            with open(feed, 'w') as f:
                json.dump([{'domain': 'econt.bg-x.cfd'}], f)
            with open(os.path.join(tmp, 'false_positives.json'), 'w') as f:
                json.dump([], f)
            with open(feed) as f:
                before = f.read()
            saved = campaigns.urlscan_candidates, campaigns.crtsh_candidates
            campaigns.urlscan_candidates = lambda s, k, d: {
                'euro-vision.is': {'sources': {'urlscan'}, 'urls': {'https://euro-vision.is/bg/'}, 'first_seen': ''}}
            campaigns.crtsh_candidates = lambda s, d: {}
            os.environ['URLSCAN_API_KEY'] = 'x'
            argv, sys.argv = sys.argv, ['x', '--feed-file', feed, '--report', os.path.join(tmp, 'r.json')]
            try:
                campaigns.main()
            finally:
                (campaigns.urlscan_candidates, campaigns.crtsh_candidates), sys.argv = saved, argv
            with open(feed) as f:
                self.assertEqual(f.read(), before)
            with open(os.path.join(tmp, 'r.json')) as f:
                self.assertEqual(json.load(f)[0]['class'], 'block (name + /bg)')


class BrandDomainInPath(unittest.TestCase):
    def test_matches(self):
        for url, brand in [('https://andoi.cc/mvr.bg/bg', 'mvr.bg'),
                           ('https://andoi.cc/mvr.bg/', 'mvr.bg'),
                           ('https://x.top/a/b/mvr.bg/bg/fines', 'mvr.bg'),
                           ('https://x.top/kit/econt.com/bg', 'econt.com'),
                           ('https://x.top/e-uslugi.mvr.bg/bg', 'e-uslugi.mvr.bg')]:
            self.assertEqual(detectopod.brand_domain_in_path(url), brand, url)

    def test_no_match(self):
        for url in ['https://www.similarweb.com/website/mvr.bg/',            # site-info page
                    'https://web.archive.org/web/2024/https://mvr.bg/bg',    # archive
                    'https://whois.com/whois/mvr.bg',                        # not first, no /bg after
                    'https://mvr.bg/bg', 'https://e-uslugi.mvr.bg/mvr.bg/bg', # the real sites
                    'https://x.top/mvr.bg.html', 'https://x.top/news/mvr.bg-fines', 'https://x.top/a/mvr.bg/en']:
            self.assertIsNone(detectopod.brand_domain_in_path(url), url)


class PathHitsInScan(unittest.TestCase):
    def run_scan(self, hits, dry_run=False, campaign_hits=(), olx_hits=()):
        tmp = tempfile.mkdtemp()
        feed = os.path.join(tmp, 'phishing_feed.json')
        fpf = os.path.join(tmp, 'false_positives.json')
        with open(feed, 'w') as f:
            json.dump([{'domain': 'known.cc', 'score': 100}], f)
        with open(fpf, 'w') as f:
            json.dump([{'domain': 'fp.cc'}], f)
        saved = (detectopod.query_urlscan, detectopod.query_urlscan_recent, detectopod.query_urlscan_paths,
                 detectopod.OUTPUT_FILE, feedlib.FALSE_POSITIVES_FILE, detectopod.time.sleep,
                 detectopod.campaigns.detector_hits, detectopod.olx_trial.detector_hits)
        detectopod.campaigns.detector_hits = lambda *a, **kw: list(campaign_hits)
        detectopod.olx_trial.detector_hits = lambda *a, **kw: list(olx_hits)
        detectopod.query_urlscan = lambda kw, max_results=0: []
        detectopod.query_urlscan_recent = lambda **kw: []
        detectopod.query_urlscan_paths = lambda **kw: hits
        detectopod.OUTPUT_FILE, feedlib.FALSE_POSITIVES_FILE = feed, fpf
        detectopod.time.sleep = lambda s: None
        try:
            returned = detectopod.scan_domains(sources=['urlscan'], dry_run=dry_run)
        finally:
            (detectopod.query_urlscan, detectopod.query_urlscan_recent, detectopod.query_urlscan_paths,
             detectopod.OUTPUT_FILE, feedlib.FALSE_POSITIVES_FILE, detectopod.time.sleep,
             detectopod.campaigns.detector_hits, detectopod.olx_trial.detector_hits) = saved
        with open(feed) as f:
            return json.load(f), returned

    hits = [{'domain': d, 'path': d + '/mvr.bg/bg/', 'url': f'https://{d}/mvr.bg/bg', 'brand': 'mvr.bg',
             'source': 'urlscan.io-path'} for d in ('andoi.cc', 'known.cc', 'fp.cc')]

    def test_new_path_hit_is_added_with_a_rule_verdict(self):
        feed, _ = self.run_scan(self.hits)
        self.assertEqual([e['domain'] for e in feed], ['known.cc', 'andoi.cc/mvr.bg/bg/'])   # known + FP skipped
        added = feed[1]
        self.assertEqual(added['evidence_url'], 'https://andoi.cc/mvr.bg/bg')
        self.assertEqual(added['llm_analysis']['rule'], 'brand-domain-in-path')
        self.assertEqual(added['llm_analysis']['decision'], 'BLOCK')

    def test_dry_run_does_not_write(self):
        feed, returned = self.run_scan(self.hits, dry_run=True)
        self.assertEqual([e['domain'] for e in feed], ['known.cc'])
        self.assertEqual([e['domain'] for e in returned], ['andoi.cc/mvr.bg/bg/'])

    def test_campaign_hit_is_added_with_campaign_tag(self):
        hit = {'domain': 'tickets-burgas27.com', 'url': '', 'rule': 'eurovision: ticket word in name',
               'keywords': ['eurovision'], 'campaign': 'eurovision-2027', 'source': 'urlscan.io-campaign',
               'analysis': 'eurovision-2027 campaign, eurovision: ticket word in name'}
        feed, _ = self.run_scan([], campaign_hits=[hit, dict(hit, domain='fp.cc')])
        added = feed[-1]
        self.assertEqual([e['domain'] for e in feed], ['known.cc', 'tickets-burgas27.com'])
        self.assertEqual(added['campaign'], 'eurovision-2027')
        self.assertEqual(added['llm_analysis']['rule'], 'eurovision: ticket word in name')
        self.assertEqual(added['llm_analysis']['decision'], 'BLOCK')

    def test_olx_hit_is_added(self):
        hit = {'domain': 'olx.bg-delivery.com', 'url': 'https://olx.bg-delivery.com/', 'rule': olx_trial.RULE_A,
               'keywords': ['olx'], 'source': 'urlscan.io-olx', 'analysis': 'x'}
        feed, _ = self.run_scan([], olx_hits=[hit])
        self.assertEqual(feed[-1]['domain'], 'olx.bg-delivery.com')
        self.assertEqual(feed[-1]['llm_analysis']['rule'], olx_trial.RULE_A)
        self.assertNotIn('campaign', feed[-1])

    def test_entry_with_path_counts_as_its_host(self):
        # second run: the stored 'andoi.cc/mvr.bg/bg/' must not be added again
        self.assertEqual(feedlib.normalize_domain('andoi.cc/mvr.bg/bg/'), 'andoi.cc')
        self.assertEqual(feedlib.normalize_domain('https://WWW.Andoi.cc/mvr.bg'), 'andoi.cc')
        self.assertIn('andoi.cc/mvr.bg/bg/', feedlib.FalsePositives([{'domain': 'andoi.cc'}]))
        self.assertEqual(detectopod.brand_path('https://andoi.cc/mvr.bg/bg/?__eat=54c5'), ('mvr.bg', 'andoi.cc/mvr.bg/bg/'))
        self.assertEqual(detectopod.brand_path('https://andoi.cc/mvr.bg'), ('mvr.bg', 'andoi.cc/mvr.bg/'))
        self.assertEqual(detectopod.brand_path('https://x.top/a/b/mvr.bg/bg/fines'), ('mvr.bg', 'x.top/a/b/mvr.bg/bg/'))


class OlxTrial(unittest.TestCase):
    def test_variants(self):
        expected = {'olx.bg-delivery.com': 'A', 'olx.deliverybg.com': 'A',
                    'olx.ordersell-id775289014.cfd': 'B', 'olx.ordersell-id2177432.click': 'B',
                    'olx-bulgaria-payment.top': 'A',
                    'olx.econt.icu': None,                 # no delivery/order word
                    'olx.bg': None, 'help.olx.bg': None,   # the real sites
                    'www.olx.com.br': None, 'olx.ro': None,
                    'golx-order.com': None}                # olx not at a label start
        for d, v in expected.items():
            self.assertEqual(olx_trial.classify(d), v, d)


if __name__ == '__main__':
    unittest.main()
