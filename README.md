# Detectopod 🔍

**Automated phishing domain detection targeting Bulgarian courier services, government e-portals, and toll payment services**

Detectopod is an automated threat intelligence system that monitors the web for phishing domains impersonating Bulgarian courier and logistics companies (Econt, Speedy, BulgariaPost), the Bulgarian Ministry of Interior e-services portal (`e-uslugi.mvr.bg`), **and** the TollPass / Vinetki toll payment services (`tollpass.bg`, `vinetki.bg`). The system runs continuously via GitHub Actions and maintains a public threat feed.

## 🎯 What It Does

Detectopod identifies phishing domains that:
- Impersonate Bulgarian courier brands (Econt, Speedy, BulgariaPost, etc.)
- Impersonate Bulgarian government e-services — specifically the MVR portal (`e-uslugi.mvr.bg`)
- Impersonate Bulgarian toll/vignette payment services — TollPass (`tollpass.bg`) and Vinetki (`vinetki.bg`)
- Use suspicious TLDs (`.cfd`, `.tk`, `.sbs`, `.cam`, `.shop`, `.autos`, `.life`, `.one`, `.cc`, etc.)
- Deploy on free hosting platforms (Cloudflare Pages, Firebase, Heroku, Netlify, Vercel)
- Exhibit classic phishing patterns (e.g., `speedy.bg-pk.cfd`, `mvrbg.sbs`, `e-uslugicye.top`, `tollpassapp.top`)

## 🚀 Features

- **URLScan.io Detection**: Per-category brand queries (couriers, government, toll) plus targeted suspicious-TLD searches
- **Automated Scanning**: Runs weekly via GitHub Actions
- **Rule-based Scoring**: Transparent scoring system (0-100) based on brand, TLD, hosting and domain patterns
- **Rule-based Triage**: Domains with an unambiguous phishing structure (`mvrbg.*`, `econt.bg-*`, `tollpass.<random>.*` ...) are decided without an API call (`detection/rules.py`)
- **LLM Analysis**: The remaining domains are reviewed by Gemini (structured JSON output), sized for the free API tier
- **False-Positive Memory**: Domains you reject are remembered in `feed/false_positives.json` and never re-added
- **Public Threat Feed**: JSON feed of detected domains updated in real-time
- **Zero Infrastructure**: Fully serverless using GitHub Actions

## 📊 Current Stats

<!-- STATS_START -->
```
Total Domains Detected: 306
Last Scan: 2026-12-15 17:53:22 UTC
Domains Processed: 2,166
Detection Rate: 0.0%
```
<!-- STATS_END -->

## 🏗️ Architecture

```
┌─────────────────┐     ┌──────────────────┐
│  URLScan.io API │────▶│  detectopod.py   │
└─────────────────┘     │  (Main Scanner)  │
                        └──────────────────┘
                                    │
                                    ▼
                           ┌──────────────────┐
                           │ Scoring Engine   │
                           │ - Keyword match  │
                           │ - Pattern detect │
                           │ - TLD analysis   │
                           └──────────────────┘
                                    │
                                    ▼
                           ┌──────────────────┐
                           │ LLM Analyzer     │
                           │ (Gemini 3.5)     │
                           └──────────────────┘
                                    │
                                    ▼
                           ┌───────────────────┐   ┌────────────────────┐
                           │  Threat Feed      │◀──│ false_positives.json│
                           │ phishing_feed.json│   │ (never re-added)   │
                           └───────────────────┘   └────────────────────┘
```

## 🔧 Installation

### Prerequisites
- Python 3.10+
- URLScan.io API key (free tier available)
- Google AI Studio API key (`GEMINI_API_KEY`, for LLM analysis, optional)

### Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/georgi-i/detectopod.git
   cd detectopod
   ```

2. **Install dependencies**
   ```bash
   pip install -r detection/requirements.txt  # just `requests`
   ```

3. **Set environment variables**
   ```bash
   export URLSCAN_API_KEY="your_urlscan_api_key"
   export GEMINI_API_KEY="your_gemini_key"  # Optional, for LLM analysis
   ```

4. **Run the scanner**
   ```bash
   # Scan (URLScan.io)
   python detection/detectopod.py --sources urlscan
   
   # Time-limited scan
   python detection/detectopod.py --duration 300  # 5 minutes
   ```

## 📋 Usage

### Manual Scanning

```bash
# Standard scan
python detection/detectopod.py --sources urlscan

# Run for specific duration
python detection/detectopod.py --duration 600 --sources urlscan
```

### LLM Analysis

```bash
# Analyze detections from the last 24 hours
python detection/llm_analyzer.py --days 1 --max-analyze 25

# Analyze with custom threshold
python detection/llm_analyzer.py --min-score 80 --max-analyze 25
```

Entries whose analysis was truncated (`UNKNOWN`) are re-queued automatically, domains
listed in `feed/false_positives.json` are skipped, and domains matching `detection/rules.py`
are decided without calling the API (their `llm_analysis.model` is `rule-based`).

### Accessing the Feed

The threat feed is automatically updated at `feed/phishing_feed.json`:

```json
[
  {
    "domain": "speedy.bg-pk.cfd",
    "score": 100,
    "detected_at": "2026-01-29T18:11:25.161773",
    "source": "urlscan.io-.cfd",
    "keywords": ["speedy"],
    "llm_analysis": {
      "model": "gemini-3.5-flash",
      "threat_level": "HIGH",
      "confidence": 98,
      "decision": "BLOCK"
    }
  },
  {
    "domain": "mvrbg.sbs",
    "score": 100,
    "detected_at": "2026-05-08T12:00:00.000000",
    "source": "urlscan.io-.sbs"
  }
]
```

Domains are stored without the `www.` prefix. `keywords` and `llm_analysis` are added by the
detector and the analyzer respectively (older entries may lack them).

Other files in `feed/`: `false_positives.json` (suppression list), `run_stats.json` and
`llm_analysis_stats.json` (last-run statistics).

## 🤖 GitHub Actions Workflows

### Scheduled Detection (`scheduled-detection.yml`)
- **Frequency**: Every Monday at noon UTC (or manually)
- **Sources**: URLScan.io
- **Timeout**: 20 minutes
- **Auto-commit**: Updates feed automatically
- All workflows that write to `feed/` share the `feed-writer` concurrency group, so they never run at the same time

### LLM Analysis (`llm_analysis.yml`)
- **Trigger**: Right after a successful Scheduled Detection run, daily at 05:17 UTC (drains the backlog), or manually
- **Triage**: domains matching a confirmed phishing pattern are decided by rules (`detection/rules.py`), no API call
- **Model**: Gemini 2.5 Flash-Lite (fallback: 3.5 Flash) via the free Google AI Studio tier, JSON output
- **Free-tier friendly**: at most 25 LLM calls per run (`max_analyze` input), one request every 6 s (`LLM_MIN_INTERVAL`), a 429 on one model switches to the other immediately, and the run stops after 3 failed domains in a row. What is left is picked up by the next run
- **Purpose**: Validate detections and remove false positives; entries with a truncated (`UNKNOWN`) analysis are re-queued automatically
- **Branch runs**: when started from a branch other than `main` it never pushes; the resulting feed is uploaded as an artifact instead

### Mark False Positive (`mark_false_positive.yml`)
Manual workflow: enter a domain, it is added to `feed/false_positives.json` and removed from the feed.

## 🚫 False Positives

`feed/false_positives.json` is the single source of truth for "never show this again".
The detector and the LLM analyzer both read it, so a listed domain is never re-added.

```json
{ "domain": "tollpass.xyz", "subdomains": true }
```

- default: exact match (`www.` is ignored)
- `"subdomains": true`: the domain **and** all its subdomains (`test.`, `dev.`, `www.` ...)
- add one from the CLI: `python detection/fp.py tollpass.xyz --subdomains`
- or via the **Mark False Positive** workflow in the Actions tab
- hosts starting with `test.`, `dev.`, `staging.`, `qa.`, `uat.`, `sandbox.` are skipped automatically

Offline tests: `python -m unittest discover -s tests`

## 🎯 Detection Logic

### Scoring System (0-100)

#### Courier Brands (Econt, Speedy, BulgariaPost…)

| Factor | Weight | Example |
|--------|--------|---------|
| Bulgarian courier brand present | +35 | `speedy`, `econt`, `bgpost` |
| Geographic indicator | +15 | `.bg`, `bulgaria`, `bg-` |
| Suspicious TLD | +30 | `.cfd`, `.tk`, `.sbs` |
| Free hosting platform | +25 | `.pages.dev`, `.web.app` |
| Brand + geo + suspicious TLD | +45 | `speedy.bg-pk.cfd` |
| Brand + suspicious TLD | +25 | `econt-paydelivery.cfd` |
| Brand + free hosting | +40 | `speedy-37a.pages.dev` |
| Brand + geo + free hosting | +30 | `econt-bg-xxx.web.app` |
| Multiple hyphens (with brand) | +8 each | `speedy-trans-bg` |
| Random alphanumeric patterns | +12 | `g63829`, `37a` |
| Phishing keywords | +15 | `payment`, `verify`, `secure` |

#### Government Brands (MVR / e-uslugi.mvr.bg)

| Factor | Weight | Example |
|--------|--------|---------|
| MVR / mvrbg / e-uslugi present | +40 | `mvr`, `mvrbg`, `e-uslugi` |
| Geographic indicator | +15 | `bggov`, `govbg`, `bg-` |
| Suspicious TLD | +30 | `.sbs`, `.cam`, `.autos`, `.shop` |
| Brand + geo + suspicious TLD | +45 | `mvr.bggov.cam` |
| Brand + suspicious TLD | +25 | `mvrbg.sbs` |
| Brand + free hosting | +40 | `mvr-bg.pages.dev` |

#### Toll/Vignette Brands (TollPass / Vinetki)

| Factor | Weight | Example |
|--------|--------|---------|
| tollpass / vinetki present | +40 | `tollpass`, `vinetki` |
| Geographic indicator | +15 | `.bg`, `bulgaria`, `bg-` |
| Suspicious TLD | +30 | `.cam`, `.top`, `.cc` |
| Brand + geo + suspicious TLD | +45 | `tollpass.klgf.cam` |
| Brand + suspicious TLD | +25 | `tollpassapp.top` |
| Brand + free hosting | +40 | `tollpass-xxx.pages.dev` |

**Threshold**: Domains scoring ≥80 are added to the feed.

### Brand Domain in the URL Path

Some kits host the clone in a folder named after the real site on an unrelated domain,
e.g. `andoi.cc/mvr.bg/bg`. The host has no brand in its name, so the detector also searches
urlscan.io for URLs that contain an official domain (`mvr.bg`, `e-uslugi.mvr.bg`, `econt.com`,
`speedy.bg`, `bgpost.bg`, `tollpass.bg`, `vinetki.bg`). A page counts when that domain is the
**first** path segment, or is followed by a `/bg` segment (`host/anything/mvr.bg/bg`).
Site-info pages and archives (`similarweb.com/website/mvr.bg`, `web.archive.org`) do not match.
Hits are added with `rule: brand-domain-in-path`, the URL as `evidence_url`, and **the path kept in
`domain`** (`andoi.cc/mvr.bg/bg/`), because the host alone does not show where the clone is. For
de-duplication and `false_positives.json` such an entry counts as its host (`andoi.cc`).

Run the detector with `--dry-run` (or the `dry_run` input of the workflow) to see what would be
added without writing the feed.

### OLX Delivery Scams

OLX is not a monitored brand (too many legitimate `olx.*` sites), but host names where a label
starts with `olx`, that contain a delivery/order/payment word (`deliver`, `order`, `pay`, `ship`,
`refund`, `sell`, `secure` ...) **and** a Bulgarian element elsewhere in the name (`bg`,
`bulgaria`) are added, e.g. `olx.bg-delivery.com`, `olx.deliverybg.com`. Official OLX sites
(`olx.bg`, `olx.pl`, `olx.com.br` ...) are excluded. Without the Bulgarian element most hits
are Polish/Brazilian OLX phishing, out of scope; `python detection/olx_trial.py` reports both.

### Temporary Campaign: Eurovision 2027 (Burgas)

`detection/campaigns.py`, active until **2027-05-31**, then it switches itself off. Each run
searches urlscan.io for Eurovision-themed host names (`eurovision`, `euro-vision`, `evroviziya`,
`burgas27`, `burgas2027`, `esc2027` ...) and adds a domain only with a **strong signal**:

- a ticket/seat word in the name, in any of the audience's languages (`tickets`, `bilet`,
  `biglietti`, `posti`, `entradas`, `billets`, `karten` ...), e.g. `tickets-burgas27.com`;
- the host city and year in the name (`burgas27`, `burgas2027`), e.g. `posti-burgas27.com`;
- a Bulgarian page (`/bg/`) in the scanned URL, e.g. `euro-vision.is/bg/...`.

A name match alone (fan sites, blogs) is not added. Legitimate sites are allowlisted
(`eurovision.com` — the only official ticket sale is `eurovision.com/tickets` —,
`eurovision2027.bg` (BNT), `eurovision.tv`, EBU domains, main fan sites); blog platforms are
ignored. Entries carry `campaign: eurovision-2027`, so they can be cleaned up together.
`python detection/campaigns.py --probe` remains a read-only trial that also queries crt.sh.

### Monitored Platforms

**Suspicious TLDs:**
`.cfd`, `.tk`, `.ml`, `.ga`, `.gq`, `.cf`, `.top`, `.xyz`, `.club`, `.online`,
`.site`, `.space`, `.click`, `.link`, `.live`, `.icu`, `.sbs`, `.cam`, `.shop`,
`.one`, `.autos`, `.life`, `.qpon`, `.uno`, `.ink`, `.cyou`, `.cc`

**Free Hosting:**
Firebase (`.web.app`, `.firebaseapp.com`), Cloudflare Pages (`.pages.dev`),
Heroku (`.herokuapp.com`), Netlify (`.netlify.app`), Vercel (`.vercel.app`),
Render, GitHub Pages, and more.

## 🎛️ Configuration

### Target Keywords

**Courier brands:**
`econt`, `speedy`, `bulgariapost`, `bgpost`, `samedaybg`, `boxnowbg`,
`cityexpressbg`, `expressonebg`, `dhl`

**Government brands (MVR):**
`mvr`, `mvrbg`, `mvr-bg`, `mvr-gov`, `e-uslugi`, `euslugi`

**Toll/vignette brands (TollPass / Vinetki):**
`tollpass`, `vinetki`

**Secondary (generic logistics):**
`tracking`, `delivery`, `shipment`, `parcel`, `payment`, `tax`, `fee`,
`customer-center`

### Geographic Indicators
`.bg`, `bulgaria`, `bg-`, `-bg`, `bggov`, `govbg`, `gov-bg`, `bg-gov`

### Thresholds

```python
SCORE_THRESHOLD = 80  # Minimum score for feed inclusion
```

## 📈 Performance

See the live numbers in [Current Stats](#-current-stats) above (updated after every scan from
`feed/run_stats.json`). A full run processes several thousand domains in a few minutes;
LLM analysis is limited by the free Google AI Studio quota, hence the rule-based triage and the small per-run budget.

Note: the rule-based score saturates at 100 for most matches, so the LLM review is what separates
real phishing from look-alikes.

## 🔐 Security Considerations

- All API keys stored as GitHub Secrets
- No sensitive data in repository
- Read-only feeds (public access)
- Automated threat intelligence sharing

## 🤝 Contributing

Contributions welcome! Areas for improvement:

1. **New detection patterns**: Suggest additional phishing indicators
2. **Expanded coverage**: Add more brands or government services
3. **Performance optimization**: Improve scanning efficiency
4. **False positive reduction**: Enhance scoring algorithms

## 📜 License

MIT License - see LICENSE file for details.

## 🙏 Acknowledgments

- [URLScan.io](https://urlscan.io/) - Primary data source
- [Google AI Studio (Gemini)](https://aistudio.google.com/) - LLM analysis API
- Bulgarian cybersecurity community

## 📞 Contact

- **Issues**: [GitHub Issues](https://github.com/georgi-i/detectopod/issues)
- **Discussions**: [GitHub Discussions](https://github.com/georgi-i/detectopod/discussions)

## ⚠️ Disclaimer

This tool is for educational and defensive security purposes only. The threat feed is provided as-is without warranty. Always verify domains before taking action.

---

**Status**: 🟢 Active | **Version**: 1.2
