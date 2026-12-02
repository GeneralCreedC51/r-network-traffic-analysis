# Network Traffic Analysis (R)

A reproducible R analysis of flow-level network traffic: data validation, cleaning, protocol and talker summaries, hourly traffic patterns, and base-R plots.

> **Author:** Cole Scott

## Why this project exists

Raw flow logs are not useful until they are cleaned, aggregated, and explained. This project demonstrates a practical R workflow: defensive input handling, derived metrics, grouped summaries, written artifacts, and charts that a network team can act on.

## Features

- Validates required columns before analysis
- Cleans invalid timestamps, byte counts, packet counts, and durations
- Removes duplicate flows
- Derives bytes per packet, throughput (Mbps), and hourly buckets
- Summarizes by protocol, source IP, hour, and denied destination
- Writes CSV reports and a plain-text summary
- Generates three PNG charts with base R only
- No third-party R packages

## Tech stack

- R 4.6.2
- Base R only (`read.csv`, `aggregate`, `barplot`, `png`)
- Reproducible synthetic dataset included

## Project layout

```
data/
  network_traffic.csv    288 synthetic flows over 24 hours
R/
  analyze_traffic.R      Analysis and plotting script
output/
  summary.txt
  protocol_summary.csv
  top_sources.csv
  hourly_traffic.csv
  denied_destinations.csv
  traffic_by_hour.png
  top_talkers.png
  protocol_mix.png
```

## Run it

Requires R installed and `Rscript` on `PATH`.

```bash
Rscript R/analyze_traffic.R
```

Or pass explicit paths:

```bash
Rscript R/analyze_traffic.R data/network_traffic.csv output
```

Example output:

```
Flows analysed: 288
Total traffic: 55.47 MB
Average throughput: 0.062 Mbps
Peak throughput: 1.132 Mbps
Average bytes per packet: 757.0
Denied flows: 27
Unique sources: 6
Unique destinations: 5

Traffic by protocol:
 protocol flows total_bytes total_packets avg_mbps peak_mbps denied_flows share_percent
      TCP    96    18856000         24240    0.063     0.923            9         33.99
      UDP    96    18329184         23952    0.067     1.072            9         33.04
     ICMP    96    18285280         24144    0.056     1.132            9         32.96

Top sources:
     src_ip total_bytes total_packets flows
 10.0.10.12     9747792         12192    48
 10.0.10.21     9456176         11904    48
 10.0.20.50     9414704         12096    48
 10.0.10.11     9399824         12336    48
 10.0.10.15     8870576         12048    48
 10.0.10.34     8581392         11760    48
```

## Run the tests

```bash
Rscript tests/test_analysis.R
```

Expected result:

```
All traffic analysis tests passed.
```

## Charts

![Traffic by hour](output/traffic_by_hour.png)

![Top source IPs](output/top_talkers.png)

![Protocol mix](output/protocol_mix.png)

## Data dictionary

| Column | Type | Description |
|---|---|---|
| `timestamp` | UTC datetime | Flow start time |
| `src_ip` | string | Source IPv4 address |
| `dst_ip` | string | Destination IPv4 address |
| `protocol` | string | TCP, UDP, or ICMP |
| `bytes` | integer | Total bytes in the flow |
| `packets` | integer | Total packets in the flow |
| `duration_seconds` | numeric | Flow duration in seconds |
| `interface` | string | Observing interface |
| `direction` | string | `inbound` or `outbound` |
| `action` | string | `ALLOW` or `DENY` |

The included dataset is synthetic and deterministic. It is designed to exercise the analysis, not to represent a real network.

## Analysis decisions

- **Validate before cleaning.** Missing columns fail fast with a clear message instead of producing misleading zeros.
- **Drop, do not repair.** Rows with impossible packet or duration values are excluded; the script does not invent data.
- **Keep derived metrics explicit.** `bytes_per_packet` and `mbps` are added as columns so every summary is auditable.
- **Use base R.** The project runs with a stock R installation, which makes it easy for a reviewer to reproduce.
- **Write artifacts, not just console output.** CSV files and PNG charts are committed so the results are visible on GitHub.

## Possible next steps

- Ingest PCAP or NetFlow exports
- Add per-subnet and per-application rollups
- Add anomaly detection for traffic spikes
- Parameterize the analysis window
- Produce an R Markdown or Quarto report

---

**Cole Scott**
