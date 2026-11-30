# two-char-domain-checker (`tcdc`)

A fast, concurrent Rust CLI tool (`tcdc`) that queries DNS (`A`, `AAAA`, `MX`, `TXT`, `NS`) and WHOIS registrar records across two-character domains for any single or multi-level TLD (such as `.com`, `.co.nz`, `.jp`, or `.org.uk`) and streams the results to CSV.

Built on **Rust Edition 2024** with `unsafe_code = "forbid"` enforced via Cargo lints.

## Features

* **Flexible CLI (`tcdc`):** Switch between `letters` (676 domains), `digits` (100 domains), or `alphanumeric` (1,296 domains), set concurrency limits, and customize output paths via flags.
* **Single & Multi-Level TLD Support:** Accepts extensions with or without leading dots (e.g., `.com`, `co.nz`, `.jp`, `org.uk`) and routes WHOIS queries to authoritative registry servers.
* **Smart WHOIS & Unregistered Detection:**
  * Distinguishes explicitly unregistered/available domains (`Unregistered`) from rate-limited or privacy-redacted lookups (`Unknown/Hidden`) by detecting registry "not found" responses (`no match`, `not found`, `no data found`, `220 available`, `status: free`).
  * Supports multi-line registrar blocks (e.g., Nominet `.uk` / `.co.uk`) and extracts `[Registrant]` and `[Organization]` holder fields for JPRS extensions (`.jp`, `.co.jp`, `.or.jp`).
* **Async & Rate-Limit Aware:** Powered by `tokio` and `futures`, bounded by a `Semaphore` to prevent overwhelming resolvers or triggering immediate WHOIS IP blocks.
* **Comprehensive DNS Sweep:** Collects `A`, `AAAA`, `MX`, `TXT`, and `NS` records concurrently using `hickory-resolver`.
* **Streaming CSV Export:** Writes results directly to disk as tasks finish, using automatic per-scan filenames (`2_<mode>_<tld>.csv`) unless a custom path is specified.
* **100% Safe Rust:** Disallows `unsafe` blocks across the crate.

## Prerequisites & `rustup` Setup

Requires **Rust 1.85.0+** (for Rust Edition 2024). Install and manage Rust using [`rustup`](https://rustup.rs/):

### Install `rustup`

* **Linux / macOS / WSL:**
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"
  ```
  *(Ubuntu/Debian users: install a C linker if needed with `sudo apt update && sudo apt install build-essential`.)*
* **Windows:** Download and run [`rustup-init.exe`](https://rustup.rs/).

### Common `rustup` Commands

| Command | Description |
| :--- | :--- |
| `rustc --version` | Verify compiler version (`>= 1.85.0`) |
| `rustup show` | Display installed and active toolchains |
| `rustup update` | Update Rust toolchains and `rustup` |
| `rustup default stable` | Set `stable` as the default toolchain |
| `rustup doc` | Open offline Rust documentation |

## Build & Installation

Clone the repository and compile `tcdc` using Cargo:

```bash
git clone https://github.com/bmwhocking/two-char-domain-checker.git
cd two-char-domain-checker
```

| Command | Purpose | Output Binary |
| :--- | :--- | :--- |
| `cargo build --release` | Optimized production build **(recommended)** | `./target/release/tcdc` |
| `cargo install --path .` | Install `tcdc` globally into `~/.cargo/bin` | `tcdc` (in `PATH`) |
| `cargo build` | Unoptimized debug build for development | `./target/debug/tcdc` |
| `cargo clean` | Remove cached build artifacts in `target/` | — |

## CLI Usage & Options

```text
Usage: tcdc [OPTIONS]
```

| Flag | Long Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `-t` | `--tld <TLD>` | `com` | Domain extension to query (e.g., `.com`, `.co.nz`, `.jp`, `org.uk`) |
| `-m` | `--mode <MODE>` | `letters` | Character set: `letters` (`aa`–`zz`), `digits` (`00`–`99`), or `alphanumeric` (`aa`–`99`) |
| `-c` | `--concurrency <NUM>` | `10` | Parallel DNS + WHOIS lookups (`1`–`100`) |
| `-o` | `--output <FILE>` | `2_<mode>_<tld>.csv` | Custom output CSV file path |
| `-h` | `--help` | — | Print help information |
| `-V` | `--version` | — | Print version information |

### Examples

**1. Scan all 676 two-letter `.com` domains with default settings** (outputs `2_letters_com.csv`):
```bash
./target/release/tcdc
```

**2. Scan two-letter `.co.nz` domains with concurrency set to `5`** (outputs `2_letters_co_nz.csv`):
```bash
./target/release/tcdc -t .co.nz -c 5
```

**3. Scan all 100 two-digit `.jp` domains** (outputs `2_digits_jp.csv`):
```bash
./target/release/tcdc --tld .jp --mode digits -c 3
```

**4. Scan all 1,296 alphanumeric `.org` domains to a custom CSV path:**
```bash
./target/release/tcdc -t org -m alphanumeric -c 5 -o org_full_scan.csv
```

**5. Run directly via Cargo** (pass `--` before `tcdc` flags):
```bash
cargo run --release -- -t .co.nz -m digits -c 5
```

Press `Ctrl+C` at any time to stop an active scan.

## Output Schema

Rows stream to the CSV file as lookups finish. If you need strict alphabetical order, sort by the `Domain` column in your spreadsheet viewer or run:

```bash
(head -n 1 2_letters_com.csv && tail -n +2 2_letters_com.csv | sort) > sorted.csv
```

| Column | Source | Format / Notes |
| :--- | :--- | :--- |
| `Domain` | Generated | Queried two-character domain (e.g., `aa.co.nz`) |
| `Registrar` | WHOIS | Registrar name, `Holder: ...` (for `.jp`/`.co.jp` `[Registrant]`/`[Organization]` tags), `Unregistered` (explicit registry "not found"), or `Unknown/Hidden` (rate-limited/redacted) |
| `Name Servers` | `NS` | Comma-separated authoritative hostnames |
| `MX Record` | `MX` | Comma-separated mail exchange hosts |
| `TXT Record` | `TXT` | Pipe-separated (`\|`) TXT strings |
| `A Record` | `A` | Comma-separated IPv4 addresses |
| `AAAA Record` | `AAAA` | Comma-separated IPv6 addresses |

## Rate Limiting & Troubleshooting

* **`Registrar` shows `Unknown/Hidden` partway through a scan:** Port 43 WHOIS servers strictly rate-limit burst queries per IP. Re-run with a lower concurrency flag such as `-c 2` or `-c 3`.
* **All domains show `Unregistered` with no DNS records on certain ccTLDs:** Some registries prohibit 2-character ASCII registrations entirely (for example, JPRS enforces a 3-character minimum for `.jp`, so only reserved organizational zones like `co.jp` or `or.jp` resolve).
* **DNS timeouts on consumer routers:** If your local router drops burst UDP DNS packets, you can switch `ResolverConfig::default()` in `src/main.rs` to `ResolverConfig::cloudflare()` or `ResolverConfig::google()`.

## Dependencies

* [`clap`](https://crates.io/crates/clap) — Command-line argument parser
* [`tokio`](https://crates.io/crates/tokio) — Async runtime and synchronization
* [`hickory-resolver`](https://crates.io/crates/hickory-resolver) — Async DNS resolver
* [`whois-rust`](https://crates.io/crates/whois-rust) — Async WHOIS client
* [`csv`](https://crates.io/crates/csv) — CSV serialization
* [`futures`](https://crates.io/crates/futures) — Concurrent stream utilities

## License

Distributed under the [MIT License](LICENSE).