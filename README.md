# 2_character_domain_checker

A concurrent Rust CLI tool that queries DNS and WHOIS records for all 676 two-letter `.com` domains (`aa.com` through `zz.com`) and exports the results to a CSV file.

## Features

- **Concurrent Lookups:** Uses `tokio` and `futures` to run asynchronous DNS and WHOIS queries in parallel, bounded by a semaphore to avoid overwhelming local resolvers or triggering immediate WHOIS rate limits.
- **Comprehensive Record Collection:** Pulls the following data for each domain:
  - **Registrar** (via Verisign WHOIS)
  - **Name Servers** (`NS`)
  - **Mail Exchange** (`MX`)
  - **Text Records** (`TXT`)
  - **IPv4 Addresses** (`A`)
  - **IPv6 Addresses** (`AAAA`)
- **CSV Export:** Streams results directly to `2_letter_domains.csv` as lookups complete.
- **Memory Safe:** Built with `#![forbid(unsafe_code)]` enforced via `Cargo.toml`.

## Prerequisites

- [Rust](https://rustup.rs/) **1.85.0 or newer** (required for Rust Edition 2024)

## Installation & Usage

1. Clone the repository:
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/2_character_domain_checker.git
   cd 2_character_domain_checker