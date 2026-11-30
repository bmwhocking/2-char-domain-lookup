use clap::{Parser, ValueEnum};
use csv::Writer;
use futures::stream::{self, StreamExt};
use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::*;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use whois_rust::{WhoIs, WhoIsLookupOptions};

/// Character set to generate 2-character domain combinations from
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ScanMode {
    /// a-z only (676 domains: aa to zz)
    Letters,
    /// 0-9 only (100 domains: 00 to 99)
    Digits,
    /// a-z and 0-9 combined (1,296 domains: aa to 99)
    Alphanumeric,
}

/// Concurrent CLI scanner for 2-character domain DNS & WHOIS records
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Character combination mode to scan
    #[arg(short, long, value_enum, default_value_t = ScanMode::Letters)]
    mode: ScanMode,

    /// Top-level domain (TLD) to query (without a leading dot, e.g. com, net, org, io)
    #[arg(short, long, default_value = "com")]
    tld: String,

    /// Maximum number of concurrent DNS + WHOIS lookups (1 to 100)
    #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=100))]
    concurrency: u16,

    /// Output CSV file path
    #[arg(short, long, default_value = "2_letter_domains.csv")]
    output: PathBuf,
}

#[derive(Debug, Default)]
struct DomainData {
    domain: String,
    registrar: String,
    name_servers: String,
    mx_record: String,
    txt_record: String,
    a_record: String,
    aaaa_record: String,
}

/// Maps common TLDs to their authoritative WHOIS host and query format
fn build_whois_config(tld: &str) -> String {
    let (host, query) = match tld {
        "com" | "net" => ("whois.verisign-grs.com", r#"domain $addr\r\n"#),
        "org" => ("whois.pir.org", r#"$addr\r\n"#),
        "io" => ("whois.nic.io", r#"$addr\r\n"#),
        "co" => ("whois.nic.co", r#"$addr\r\n"#),
        "ai" => ("whois.nic.ai", r#"$addr\r\n"#),
        "me" => ("whois.nic.me", r#"$addr\r\n"#),
        "xyz" => ("whois.nic.xyz", r#"$addr\r\n"#),
        "dev" | "app" => ("whois.nic.google", r#"$addr\r\n"#),
        "nz" => ("whois.srs.net.nz", r#"$addr\r\n"#),
        "uk" => ("whois.nic.uk", r#"$addr\r\n"#),
        "de" => ("whois.denic.de", r#"-T dn,ace $addr\r\n"#),
        _ => ("whois.iana.org", r#"$addr\r\n"#),
    };

    format!(
        r#"{{
            "{tld}": {{
                "host": "{host}",
                "query": "{query}"
            }},
            "_": {{
                "ip": {{
                    "host": "whois.arin.net",
                    "query": "n + $addr\r\n"
                }}
            }}
        }}"#
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    let tld = cli.tld.trim().trim_start_matches('.').to_lowercase();
    if tld.is_empty() || !tld.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!(
            "Invalid TLD '{}'. Provide a clean extension like 'com' or 'io'.",
            cli.tld
        )
        .into());
    }

    let concurrency = usize::from(cli.concurrency);

    // 1. Initialize the Async DNS Resolver
    let resolver = Arc::new(TokioAsyncResolver::tokio(
        ResolverConfig::default(),
        ResolverOpts::default(),
    ));

    // 2. Initialize WHOIS client dynamically for the chosen TLD
    let whois_json = build_whois_config(&tld);
    let whois = Arc::new(WhoIs::from_string(&whois_json)?);

    // 3. Setup CSV Writer
    let mut wtr = Writer::from_path(&cli.output)?;
    wtr.write_record([
        "Domain",
        "Registrar",
        "Name Servers",
        "MX Record",
        "TXT Record",
        "A Record",
        "AAAA Record",
    ])?;

    // 4. Build character pool based on --mode
    let chars: Vec<char> = match cli.mode {
        ScanMode::Letters => ('a'..='z').collect(),
        ScanMode::Digits => ('0'..='9').collect(),
        ScanMode::Alphanumeric => ('a'..='z').chain('0'..='9').collect(),
    };

    let mut domains = Vec::with_capacity(chars.len() * chars.len());
    for &c1 in &chars {
        for &c2 in &chars {
            domains.push(format!("{c1}{c2}.{tld}"));
        }
    }

    let total_domains = domains.len();
    let semaphore = Arc::new(Semaphore::new(concurrency));

    println!(
        "Scanning {} '.{}' domains (mode: {:?}, concurrency: {}) -> {}",
        total_domains,
        tld,
        cli.mode,
        concurrency,
        cli.output.display()
    );

    // 5. Process concurrently
    let mut stream = stream::iter(domains)
        .map(|domain| {
            let resolver = Arc::clone(&resolver);
            let whois = Arc::clone(&whois);
            let permit = Arc::clone(&semaphore);

            tokio::spawn(async move {
                let _permit = permit.acquire().await.expect("Semaphore unexpectedly closed");
                let mut data = DomainData {
                    domain: domain.clone(),
                    ..Default::default()
                };

                // A Record
                if let Ok(lookup) = resolver.ipv4_lookup(domain.as_str()).await {
                    let ips: Vec<String> = lookup.iter().map(|ip| ip.to_string()).collect();
                    data.a_record = ips.join(", ");
                }

                // AAAA Record
                if let Ok(lookup) = resolver.ipv6_lookup(domain.as_str()).await {
                    let ips: Vec<String> = lookup.iter().map(|ip| ip.to_string()).collect();
                    data.aaaa_record = ips.join(", ");
                }

                // MX Record
                if let Ok(lookup) = resolver.mx_lookup(domain.as_str()).await {
                    let mxs: Vec<String> = lookup
                        .iter()
                        .map(|mx| mx.exchange().to_string())
                        .collect();
                    data.mx_record = mxs.join(", ");
                }

                // TXT Record
                if let Ok(lookup) = resolver.txt_lookup(domain.as_str()).await {
                    let txts: Vec<String> = lookup.iter().map(|txt| txt.to_string()).collect();
                    data.txt_record = txts.join(" | ");
                }

                // NS Record
                if let Ok(lookup) = resolver.ns_lookup(domain.as_str()).await {
                    let ns: Vec<String> = lookup.iter().map(|ns| ns.to_string()).collect();
                    data.name_servers = ns.join(", ");
                }

                // WHOIS Lookup (Registrar) using Rust 2024 let-chains
                if let Ok(options) = WhoIsLookupOptions::from_string(domain.as_str())
                    && let Ok(whois_res) = whois.lookup_async(options).await
                {
                    for line in whois_res.lines() {
                        let trimmed = line.trim();
                        if trimmed.to_lowercase().starts_with("registrar:") {
                            data.registrar = trimmed
                                .split_once(':')
                                .map(|(_, v)| v.trim().to_string())
                                .unwrap_or_default();
                            break;
                        }
                    }
                }

                if data.registrar.is_empty() {
                    data.registrar = "Unknown/Hidden".to_string();
                }

                println!("Processed: {}", data.domain);
                data
            })
        })
        .buffer_unordered(concurrency);

    // 6. Stream results to CSV as they finish
    let mut completed = 0usize;
    while let Some(result) = stream.next().await {
        if let Ok(data) = result {
            wtr.write_record([
                data.domain,
                data.registrar,
                data.name_servers,
                data.mx_record,
                data.txt_record,
                data.a_record,
                data.aaaa_record,
            ])?;
            completed += 1;
        }
    }

    wtr.flush()?;
    println!(
        "Finished! Wrote {}/{} domains to {}",
        completed,
        total_domains,
        cli.output.display()
    );

    Ok(())
}
