#!/usr/bin/env Rscript

# Network traffic analysis
# Author: Cole Scott
#
# Reads a flow-level CSV, validates and cleans it, produces summary tables,
# and renders base-R plots. No third-party packages are required.
#
# Usage:
#   Rscript R/analyze_traffic.R [input.csv] [output_dir]

required_columns <- c(
  "timestamp", "src_ip", "dst_ip", "protocol", "bytes", "packets",
  "duration_seconds", "interface", "direction", "action"
)

read_traffic <- function(path) {
  if (!file.exists(path)) {
    stop(sprintf("Input file not found: %s", path), call. = FALSE)
  }

  traffic <- read.csv(path, stringsAsFactors = FALSE, check.names = FALSE)
  missing_columns <- setdiff(required_columns, names(traffic))

  if (length(missing_columns) > 0) {
    stop(
      sprintf("Missing required columns: %s", paste(missing_columns, collapse = ", ")),
      call. = FALSE
    )
  }

  traffic
}

clean_traffic <- function(traffic) {
  traffic$timestamp <- as.POSIXct(
    traffic$timestamp,
    format = "%Y-%m-%d %H:%M:%S",
    tz = "UTC"
  )
  traffic$bytes <- as.numeric(traffic$bytes)
  traffic$packets <- as.numeric(traffic$packets)
  traffic$duration_seconds <- as.numeric(traffic$duration_seconds)
  traffic$protocol <- toupper(trimws(traffic$protocol))
  traffic$src_ip <- trimws(traffic$src_ip)
  traffic$dst_ip <- trimws(traffic$dst_ip)
  traffic$action <- toupper(trimws(traffic$action))

  valid <- !is.na(traffic$timestamp) &
    !is.na(traffic$bytes) & traffic$bytes >= 0 &
    !is.na(traffic$packets) & traffic$packets > 0 &
    !is.na(traffic$duration_seconds) & traffic$duration_seconds > 0 &
    nzchar(traffic$src_ip) & nzchar(traffic$dst_ip)

  traffic <- traffic[valid, ]
  traffic <- traffic[!duplicated(traffic), ]

  traffic$bytes_per_packet <- traffic$bytes / traffic$packets
  traffic$mbps <- (traffic$bytes * 8) / (traffic$duration_seconds * 1e6)
  traffic$hour <- format(traffic$timestamp, "%Y-%m-%d %H:00", tz = "UTC")
  traffic$is_denied <- traffic$action == "DENY"
  traffic$flow_count <- 1

  traffic
}

summarise_by_protocol <- function(traffic) {
  summary <- do.call(
    rbind,
    lapply(split(traffic, traffic$protocol), function(rows) {
      data.frame(
        protocol = rows$protocol[1],
        flows = nrow(rows),
        total_bytes = sum(rows$bytes),
        total_packets = sum(rows$packets),
        avg_mbps = round(mean(rows$mbps), 3),
        peak_mbps = round(max(rows$mbps), 3),
        denied_flows = sum(rows$is_denied),
        stringsAsFactors = FALSE
      )
    })
  )

  summary$share_percent <- round(100 * summary$total_bytes / sum(summary$total_bytes), 2)
  summary <- summary[order(-summary$total_bytes), ]
  rownames(summary) <- NULL
  summary
}

summarise_top_sources <- function(traffic, limit = 10) {
  totals <- aggregate(
    cbind(total_bytes = bytes, total_packets = packets, flows = flow_count) ~ src_ip,
    data = traffic,
    FUN = sum
  )
  totals <- totals[order(-totals$total_bytes), ]
  rownames(totals) <- NULL
  head(totals, limit)
}

summarise_hourly <- function(traffic) {
  hourly <- aggregate(
    cbind(total_bytes = bytes, flows = flow_count) ~ hour,
    data = traffic,
    FUN = sum
  )
  hourly <- hourly[order(hourly$hour), ]
  hourly$total_mb <- round(hourly$total_bytes / 1e6, 3)
  rownames(hourly) <- NULL
  hourly
}

summarise_denied <- function(traffic) {
  denied <- traffic[traffic$is_denied, ]

  if (nrow(denied) == 0) {
    return(data.frame(dst_ip = character(), denied_flows = integer()))
  }

  summary <- aggregate(flow_count ~ dst_ip, data = denied, FUN = sum)
  summary <- summary[order(-summary$flow_count), ]
  rownames(summary) <- NULL
  summary
}

render_plots <- function(traffic, protocol_summary, top_sources, hourly, output_dir) {
  hourly_labels <- sub("^.* ", "", hourly$hour)

  png(
    filename = file.path(output_dir, "traffic_by_hour.png"),
    width = 1200, height = 700, res = 110
  )
  par(mar = c(7, 4, 4, 2))
  barplot(
    hourly$total_mb,
    names.arg = hourly_labels,
    las = 2,
    cex.names = 0.7,
    col = "#2f6fed",
    border = NA,
    main = "Network traffic by hour (UTC)",
    ylab = "Megabytes"
  )
  dev.off()

  top <- top_sources[order(top_sources$total_bytes), ]
  png(
    filename = file.path(output_dir, "top_talkers.png"),
    width = 1200, height = 700, res = 110
  )
  par(mar = c(5, 9, 4, 2))
  barplot(
    top$total_bytes / 1e6,
    names.arg = top$src_ip,
    horiz = TRUE,
    las = 1,
    col = "#0a7c42",
    border = NA,
    main = "Top source IPs by bytes",
    xlab = "Megabytes"
  )
  dev.off()

  png(
    filename = file.path(output_dir, "protocol_mix.png"),
    width = 1000, height = 700, res = 110
  )
  par(mar = c(4, 4, 4, 2))
  barplot(
    protocol_summary$total_bytes / 1e6,
    names.arg = protocol_summary$protocol,
    col = c("#2f6fed", "#f59e0b", "#8b5cf6")[seq_len(nrow(protocol_summary))],
    border = NA,
    main = "Bytes by protocol",
    ylab = "Megabytes"
  )
  dev.off()
}

main <- function() {
  args <- commandArgs(trailingOnly = TRUE)
  input_path <- if (length(args) >= 1) args[1] else "data/network_traffic.csv"
  output_dir <- if (length(args) >= 2) args[2] else "output"

  dir.create(output_dir, showWarnings = FALSE, recursive = TRUE)

  traffic <- clean_traffic(read_traffic(input_path))
  if (nrow(traffic) == 0) {
    stop("No valid traffic rows remain after cleaning.", call. = FALSE)
  }

  protocol_summary <- summarise_by_protocol(traffic)
  top_sources <- summarise_top_sources(traffic)
  hourly <- summarise_hourly(traffic)
  denied <- summarise_denied(traffic)

  write.csv(protocol_summary, file.path(output_dir, "protocol_summary.csv"), row.names = FALSE)
  write.csv(top_sources, file.path(output_dir, "top_sources.csv"), row.names = FALSE)
  write.csv(hourly, file.path(output_dir, "hourly_traffic.csv"), row.names = FALSE)
  write.csv(denied, file.path(output_dir, "denied_destinations.csv"), row.names = FALSE)

  summary_lines <- c(
    sprintf("Flows analysed: %d", nrow(traffic)),
    sprintf("Total traffic: %.2f MB", sum(traffic$bytes) / 1e6),
    sprintf("Average throughput: %.3f Mbps", mean(traffic$mbps)),
    sprintf("Peak throughput: %.3f Mbps", max(traffic$mbps)),
    sprintf("Average bytes per packet: %.1f", mean(traffic$bytes_per_packet)),
    sprintf("Denied flows: %d", sum(traffic$is_denied)),
    sprintf("Unique sources: %d", length(unique(traffic$src_ip))),
    sprintf("Unique destinations: %d", length(unique(traffic$dst_ip)))
  )

  writeLines(summary_lines, file.path(output_dir, "summary.txt"))
  render_plots(traffic, protocol_summary, top_sources, hourly, output_dir)

  cat(paste(summary_lines, collapse = "\n"), "\n\n")
  cat("Traffic by protocol:\n")
  print(protocol_summary, row.names = FALSE)
  cat("\nTop sources:\n")
  print(top_sources, row.names = FALSE)
  cat(sprintf("\nWrote reports and plots to %s\n", normalizePath(output_dir)))
}

if (sys.nframe() == 0) {
  main()
}
