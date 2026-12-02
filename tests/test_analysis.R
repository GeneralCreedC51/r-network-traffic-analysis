#!/usr/bin/env Rscript

# Tests for the network traffic analysis functions.
# Author: Cole Scott
#
# Run with:
#   Rscript tests/test_analysis.R

source("R/analyze_traffic.R")

sample_traffic <- data.frame(
  timestamp = c(
    "2026-01-01 00:00:00",
    "2026-01-01 00:05:00",
    "2026-01-01 00:10:00",
    "not-a-timestamp"
  ),
  src_ip = c("10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.3"),
  dst_ip = c("10.0.0.10", "10.0.0.10", "10.0.0.11", "10.0.0.12"),
  protocol = c("tcp", "UDP", "TCP", "ICMP"),
  bytes = c(1000, 2000, -5, 3000),
  packets = c(10, 20, 30, 40),
  duration_seconds = c(1, 2, 3, 4),
  interface = rep("Ethernet0", 4),
  direction = rep("inbound", 4),
  action = c("ALLOW", "DENY", "ALLOW", "ALLOW"),
  stringsAsFactors = FALSE
)

cleaned <- clean_traffic(sample_traffic)

stopifnot(nrow(cleaned) == 2)
stopifnot(all(cleaned$protocol == c("TCP", "UDP")))
stopifnot(abs(cleaned$mbps[1] - 0.008) < 1e-9)
stopifnot(cleaned$is_denied[2] == TRUE)

protocol_summary <- summarise_by_protocol(cleaned)
stopifnot(nrow(protocol_summary) == 2)
stopifnot(sum(protocol_summary$flows) == 2)
stopifnot(abs(sum(protocol_summary$share_percent) - 100) < 0.01)

top_sources <- summarise_top_sources(cleaned)
stopifnot(nrow(top_sources) == 2)
stopifnot(top_sources$src_ip[1] == "10.0.0.2")

hourly <- summarise_hourly(cleaned)
stopifnot(nrow(hourly) == 1)
stopifnot(hourly$total_bytes[1] == 3000)

denied <- summarise_denied(cleaned)
stopifnot(nrow(denied) == 1)
stopifnot(denied$dst_ip[1] == "10.0.0.10")
stopifnot(denied$flow_count[1] == 1)

cat("All traffic analysis tests passed.\n")
