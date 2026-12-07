# LogHound on real attack data

The demo data is synthetic. To check that LogHound works on the real world, I ran it on a **real SSH server log**: four weeks of an internet-facing server being attacked.

**Dataset:** the OpenSSH log from [Loghub](https://github.com/logpai/loghub), a research collection of real system logs (Zhu et al., *"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics"*, ISSRE 2023), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). 655,146 lines from a lab server, Dec 10 2017 → Jan 7 2018. The raw file isn't committed (73 MB); see [Reproduce it](#reproduce-it).

## Headline numbers

| | |
|---|---|
| Log lines | 655,146 |
| Login events extracted | **345,056** (344,874 failures, 182 successes) |
| Attacking IPs | 1,010 |
| Distinct usernames tried | 1,751 |
| Brute-force campaigns detected | 257, from 186 IPs (14 of them spanning several IPs in one /24) |
| Password-spray campaigns detected | 116, from 83 IPs (63 of which also brute-forced) |
| Severity (scored per alert) | 23 high, 114 medium, 236 low; no attacker targeted a real account |
| Successful logins after an attack | **0**: no attacker got in |
| Alerts on the 9 real users of the server | **0** false positives |

## What attackers actually did

**They go after `root`.** 93.9% of all failed attempts used the username `root`. The rest read like a botnet wordlist:

| Username | Attempts | IPs | Why attackers try it |
|---|---|---|---|
| `root` | 323,827 | 588 | Full control if it works |
| `admin` | 8,214 | 440 | Default on countless appliances |
| `test` | 543 | 88 | Forgotten test accounts |
| `oracle` | 489 | 71 | Oracle database installs |
| `support` | 486 | 117 | Vendor support accounts |
| `pi` | 352 | 110 | Raspberry Pi default user |
| `ubnt` | 214 | 88 | Ubiquiti router default |
| `postgres`, `nagios`, `zabbix` | 216 / 296 / 177 | | Service accounts from common software |

**A few IPs do most of the work.** The top 10 IPs account for 75% of all attempts. The worst, `59.63.188.30`, tried `root` **86,294 times** in one campaign of 3 bursts over 2 days.

**Sprays are real.** `218.4.104.194` tried **134 different usernames in 7 minutes**: `adam`, `adm`, `admin`, `administrator`, `agent`, `alan`… in alphabetical order, which is clearly a scripted wordlist.

**Attacks come in waves.** December averaged ~5,600 failures/day. Then, starting New Year's Day, **244,000 attempts hit in 5 days** (71% of all attempts in the log), peaking at 77,408 on Jan 4. There's also a gap in the log from Dec 24-28, likely a collection outage.

**Real users weren't flagged.** The server's 9 real users (e.g. `curi`: 63 logins, 9 typos) produce occasional failures, but never 10 in a burst, so none of them raised an alert.

## What the real data broke (and what I fixed)

The synthetic data passed every test. The real data still found three problems:

### 1. Half the attacks were invisible
rsyslog collapses identical messages into one line:
```
Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]
```
The parser ignored these, but they hid **184,011 failed attempts**, more than the 160,467 individual failure lines. Without the fix, LogHound would have under-counted the attacks by 53%. The parser now reads the inner message and records it N times.

### 2. January came before December
Classic syslog timestamps (`Dec 10 07:13:56`) have no year, and this log crosses New Year. Every line got the same year, so January's events were dated *before* December's. The new `LineParser` tracks the year and rolls it over when the month jumps backwards.

### 3. Alert fatigue
The brute-force rule raised one alert per burst: **571 alerts for 186 IPs**, and **31 for a single IP**. A real analyst would start ignoring the queue.

I measured before changing anything. Widening the burst gap barely helped:

| Burst gap | Alerts | Most alerts for one IP |
|---|---|---|
| 60 s (original) | 571 | 31 |
| 5 min | 518 | 31 |
| 1 hour | 497 | 31 |

Attackers don't pause for minutes; they come back session after session for days. So the fix was **grouping**: gaps-and-islands applied twice (failures → bursts, then bursts → campaigns while the IP returns within 24 h), with one alert per campaign.

**Result: 571 → 306 alerts (−46%), and the worst IP went from 31 alerts to 11.** Each alert now says how many bursts it covers. My first implementation took 9.4 s on this data (a correlated subquery per campaign). Rewriting it as one hash join brought it to 0.58 s.

The password-spray rule had the same problem (one IP ran 31 separate sprays over four weeks: 31 alerts), so it got the same two-level grouping: **195 → 136 spray alerts (−30%)**, and that IP went from 31 alerts to 6.

**Across both rules: 766 → 442 alerts (−42%).** The noisiest attacker before, `103.99.0.122`, went from 37 alerts to 12. The IPs with the most alerts now are three `5.188.10.x` addresses (17-21 each), which is what's left to solve:

Three sprayers in the same network (`5.188.10.156`, `.180`, `.182`) took turns, each returning every 25-40 hours, just outside the 24-hour window, so each still got ~10 alerts per rule. Widening the window to 48 h would have merged them, but it would also merge unrelated attacks days apart. **Grouping by network instead of by single IP was the better fix:** 37 /24 networks had more than one attacking IP (e.g. 10 addresses in `218.65.30.0/24` made 35,589 attempts between them). Campaigns are now built per `/24` (`/64` for IPv6), and a campaign from a single IP is still narrowed to that one address.

| Stage | Alerts |
|---|---|
| One alert per burst (original) | 766 |
| + campaigns per IP | 442 |
| + campaigns per `/24` network | **373 (−51% overall)** |

The `5.188.10.x` network went from ~58 alerts across its three IPs to 11. The compromise rule now also matches a successful login from *any* address in the attacking network: brute-forcing from one IP and logging in from its neighbour is the same attacker.

## Threat intel: what AbuseIPDB says about these attackers today

I checked all **206 IPs that raised an alert** against [AbuseIPDB](https://www.abuseipdb.com) in December 2026, about nine years after the attacks. It took 206 of the day's 900 lookups and ~90 seconds; the results are cached for 24 h.

**Reputation expires.** 204 of 206 IPs come back with a confidence score of 0 today, and only 18 were reported at all in the past year. That includes every one of the 10 heaviest attackers (up to 86,294 attempts each). Home ISP addresses get reassigned and cloud servers get recycled, so an IP that was attacking in 2018 now belongs to someone else. **IP blocklists are perishable**, and checking an IP is only meaningful close to when it attacked. That's why LogHound stores *when* each lookup happened and re-checks after 24 h.

**Where the attacks came from** (country from AbuseIPDB, which also fills in the dashboard's map table, since these IPs aren't in the sample GeoIP table):

| Country | Attacking IPs | Share of IPs | Attempts | Share of attempts |
|---|---|---|---|---|
| China | 90 | 44% | 321,823 | **93%** |
| United States | 25 | 12% | 1,449 | 0.4% |
| Netherlands | 11 | 5% | 217 | 0.1% |
| Vietnam | 10 | 5% | 1,743 | 0.5% |
| Italy | 9 | 4% | 607 | 0.2% |

The breadth of the attack is global, but its volume is not: Chinese IPs (mostly CHINANET provincial networks) made 93% of all attempts. Attacks from elsewhere were short probes.

**Many attackers rent their servers.** 80 of the IPs (39%) are data-center or hosting addresses, not home connections. **DigitalOcean is the single most common network** (21 IPs), and two of its addresses (`159.89.38.66`, `165.227.124.44`) were *still being reported by other organisations this month*. They're probably not the same attacker as in 2018, but the same kind of cheap rented server.

## Still open

- **A /24 can hold unrelated machines** (e.g. different customers of one cloud provider), so two separate attackers could share a campaign. Each alert lists its individual IPs so an analyst can tell, and the busiest one is shown first.
- **Location-based rules can't fire here:** impossible travel needs coordinates, and the 182 successful logins came from IPs without alerts, so they weren't enriched. A real GeoIP database (MaxMind GeoLite2) would cover every IP.
- **Lookups run one at a time** (~0.45 s each). A batch of 100 takes ~45 s; running a few in parallel would cut that.

## Reproduce it

```bash
# 1. download SSH.tar.gz (4.6 MB) from https://zenodo.org/records/8196385 and extract SSH.log
# 2. start from an empty database
docker compose down -v && docker compose up -d
# 3. load it (the first line is from 2017; the parser handles the rollover into 2018)
docker compose cp SSH.log api:/tmp/SSH.log
docker compose exec api python -m scripts.load_file /tmp/SSH.log --type ssh --year 2017
```
Loading and running all rules takes ~15 seconds.
