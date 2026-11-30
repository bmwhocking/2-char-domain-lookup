# two-char-domain-checker

![Rust Edition](https://img.shields.io/badge/edition-2024-orange)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Unsafe Forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)

A concurrent Rust CLI tool that queries DNS (`A`, `AAAA`, `MX`, `TXT`, `NS`) and WHOIS registrar records across all 676 two-letter `.com` domains (`aa.com`–`zz.com`) and exports the results to CSV.

## Features

- **Async & Concurrent:** Uses `tokio` and `futures` to run parallel lookups without blocking threads.
- **Rate-Limit Aware:** Throttles concurrent WHOIS requests with a `tokio::sync::Semaphore` to reduce IP bans from Verisign.
- **Comprehensive Lookups:** Collects `A`, `AAAA`, `MX`, `TXT`, and `NS` records via `hickory-resolver`, plus `Registrar` metadata via `whois-rust`.
- **Streaming CSV Export:** Writes results directly to `2_letter_domains.csv` as tasks complete.
- **Memory Safe:** Enforces `unsafe_code = "forbid"` via Cargo lints.

## Prerequisites & `rustup` Setup

Requires **Rust 1.85.0+** (for Rust Edition 2024). Install and manage Rust using [`rustup`](https://rustup.rs/):

### Install `rustup`

- **Linux / macOS / WSL:**
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"
  ```
  *(Ubuntu/Debian users: install a C linker if needed with `sudo apt update && sudo apt install build-essential`.)*
- **Windows:** Download and run [`rustup-init.exe`](https://rustup.rs/).

### Common `rustup` Commands

| Command | Description |
| :--- | :--- |
| `rustc --version` | Verify compiler version (`>= 1.85.0`) |
| `rustup show` | Display installed and active toolchains |
| `rustup update` | Update Rust toolchains and `rustup` |
| `rustup default stable` | Set `stable` as the default toolchain |
| `rustup doc` | Open offline Rust documentation |

## Build Instructions

Clone the repository and compile using Cargo:

```bash
git clone https://github.com/bmwhocking/two-char-domain-checker.git
cd two-char-domain-checker
```

| Command | Purpose | Output Binary |
| :--- | :--- | :--- |
| `cargo build --release` | Optimized production build **(recommended)** | `target/release/two_character_domain_checker` |
| `cargo build` | Unoptimized debug build for development | `target/debug/two_character_domain_checker` |
| `cargo clean` | Remove cached build artifacts in `target/` | — |
| `cargo install --path .` | Install binary globally to `~/.cargo/bin` | `~/.cargo/bin/two_character_domain_checker` |

## Usage

The application runs as a zero-argument batch scanner. It queries `aa.com` through `zz.com`, prints progress to `stdout`, and writes `2_letter_domains.csv` to your **current working directory**. Press `Ctrl+C` at any time to stop a scan.

### Run via Cargo

```bash
# Build (if needed) and run with release optimizations
cargo run --release

# Suppress Cargo build status lines so only scanner output is shown
cargo run --release --quiet
```

### Run the Standalone Binary

Run the compiled executable from any directory where you want `2_letter_domains.csv` saved:

```bash
mkdir -p ~/scans && cd ~/scans
/path/to/two-char-domain-checker/target/release/two_character_domain_checker
```

## Configuration

Runtime parameters can be adjusted directly in `src/main.rs` before running `cargo run --release`:

| Setting | Location in `src/main.rs` | Default | Customization |
| :--- | :--- | :--- | :--- |
| **Concurrency** | `Semaphore::new(10)` & `.buffer_unordered(10)` | `10` | Lower to `2`–`3` if Verisign rate-limits WHOIS queries |
| **Output Path** | `Writer::from_path("2_letter_domains.csv")` | `2_letter_domains.csv` | Change target CSV filename or path |
| **Character Range** | `'a'..='z'` loops | `aa.com`–`zz.com` | Change to `'0'..='9'` for `00.com`–`99.com` |
| **DNS Resolver** | `ResolverConfig::default()` | System DNS | Use `ResolverConfig::cloudflare()` or `::google()` |

## Output Schema

Rows are written as lookups finish; sort by `Domain` if strict alphabetical order is needed.

| Column | Source | Format |
| :--- | :--- | :--- |
| `Domain` | Generated | Queried domain (e.g., `aa.com`) |
| `Registrar` | WHOIS | Registrar name, or `Unknown/Hidden` if private/rate-limited |
| `Name Servers` | `NS` | Comma-separated hostnames |
| `MX Record` | `MX` | Comma-separated mail exchange hosts |
| `TXT Record` | `TXT` | Pipe-separated (` \| `) TXT strings |
| `A Record` | `A` | Comma-separated IPv4 addresses |
| `AAAA Record` | `AAAA` | Comma-separated IPv6 addresses |

## Dependencies

- [`tokio`](https://crates.io/crates/tokio) — Async runtime and synchronization
- [`hickory-resolver`](https://crates.io/crates/hickory-resolver) — Async DNS resolver
- [`whois-rust`](https://crates.io/crates/whois-rust) — Async WHOIS client
- [`csv`](https://crates.io/crates/csv) — CSV serialization
- [`futures`](https://crates.io/crates/futures) — Concurrent stream utilities

## License

Distributed under the [MIT License](LICENSE).