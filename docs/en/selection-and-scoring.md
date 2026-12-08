# Proxy Selection and Scoring

> **Development status:** Proxy selection and scoring are implemented but remain under active development. Defaults and scoring policies may change.

## 1. Overview

Ubuntu Proxy Manager ranks eligible, healthy proxies using validation history, latency, and test freshness.

The selection process reads proxy records and validation history from the local SQLite database. It does not establish proxy connections or modify operating-system network settings.

Selection does not automatically enable a system proxy, TUN mode, firewall rules, or routing changes.

## 2. Basic usage

Select up to 10 eligible proxies using the default settings:

```bash
proxy-manager select
```

Select up to 5 proxies with Germany as the expected country:

```bash
proxy-manager select --country DE --limit 5
```

Filter candidates by protocol:

```bash
proxy-manager select --protocol socks5 --limit 3
```

Request JSON output:

```bash
proxy-manager select --country DE --json
```

Default options:

- Expected country: `DE`
- Maximum results: `10`
- Protocol: no protocol filter

To inspect the options supported by your installed version:

```bash
proxy-manager select --help
```

## 3. Eligibility requirements

A proxy is returned by the selection command only if it meets all required eligibility conditions:

- Its stored status is `healthy`.
- It has validation history for every required stage.
- The latest test in every required stage passed successfully.
- Its exit IP has been verified as a globally routable public IP.
- Its detected exit country matches the expected country.

The required validation stages are:

1. Connectivity
2. Protocol
3. Functionality
4. Exit IP
5. Geolocation

A successful TCP connection alone does not establish that a proxy is fully functional.

## 4. Scoring model

The final score combines three components:

| Component | Weight |
|---|---:|
| Reliability | 70% |
| Latency | 20% |
| Freshness | 10% |

The resulting score is bounded between 0 and 100.

### 4.1 Reliability score

Reliability is calculated from the success rates of five validation stages.

| Validation stage | Weight |
|---|---:|
| Connectivity | 20% |
| Protocol | 15% |
| Functionality | 25% |
| Exit IP | 20% |
| Geolocation | 20% |

For each stage, the scorer uses up to the latest 20 test records.

The stage success rate is calculated as:

`successful tests / retained tests`

The weighted stage rates are combined to produce the reliability score.

### 4.2 Latency score

Latency is calculated from successful latency measurements in the retained test histories.

The configured reference value is 1500 milliseconds.

The score decreases linearly as average latency approaches 1500 ms:

`max(0, 100 × (1 - average latency / 1500))`

If no successful latency measurements are available, the latency score is zero.

### 4.3 Freshness score

Freshness reflects the age of the proxy's latest test result.

The default freshness half-life is six hours:

- A test performed just now receives a score close to 100.
- A test that is six hours old receives a score of approximately 50.
- Older test results receive progressively lower scores.

If the latest test timestamp cannot be interpreted, the freshness score is zero.

## 5. Eligibility and score limits

The scorer checks the latest result for each required validation stage.

A missing stage or a latest unsuccessful result makes the proxy ineligible.

Additional eligibility checks include:

- Healthy proxy status
- Verified public exit IP
- Matching detected and expected exit country

The scoring system limits the final score of an ineligible proxy to a maximum of 49.

However, the selection command returns only eligible candidates. Therefore, an ineligible proxy is not returned merely because it has a high calculated score.

## 6. Ranking

Eligible candidates are sorted using the following order:

1. Higher final score
2. Higher freshness score when final scores are equal
3. Lower proxy ID when both scores are equal

The `--limit` option controls the maximum number of returned candidates.

## 7. Output formats

### Text output

The normal output includes:

- Rank
- Proxy ID
- IP address and port
- Protocol
- Detected country
- Final score
- Average latency

If no eligible healthy proxies are available, the command displays:

`No eligible healthy proxies found.`

### JSON output

Use `--json` to receive structured output.

The scoring fields include:

- `score`
- `reliability_score`
- `latency_score`
- `freshness_score`
- `eligible`
- `latest_tested_at`

The JSON output also contains the proxy's stored fields.

## 8. Country and geolocation limitations

The country option specifies the expected exit country.

It does not prove the physical location of the proxy server.

GeoIP databases provide estimates and may produce different results for the same IP address. A country match should therefore be interpreted as a validation signal, not proof of physical location.

## 9. Important limitations

- Scores depend on the available validation history.
- Scores may change when new validation results are recorded.
- A high score does not guarantee future availability.
- A high score does not guarantee compatibility with every destination or application.
- Selection does not automatically configure or activate a system-wide proxy.
- Scoring defaults and eligibility policies may change while the project is under active development.

## 10. Inspecting the implementation

To inspect the command options:

```bash
proxy-manager select --help
```

The main implementation files are:

- `proxy_manager/scoring/scorer.py`
- `proxy_manager/selector/selector.py`
- `proxy_manager/selector/service.py`
