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
| Brute-force campaigns detected | 306, from 186 IPs |
| Password sprays detected | 195, from 83 IPs (63 of which also brute-forced) |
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

## Still open

- **Password sprays aren't grouped yet:** 195 alerts from 83 IPs. The same campaign approach would apply.
- **No real geolocation:** these IPs aren't in the sample GeoIP table, so the location-based rules (impossible travel, new country) can't fire. The threat-intel lookup (AbuseIPDB) adds each attacker's country.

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
