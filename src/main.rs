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
    /// Domain extension / TLD to query (e.g. .com, .co.nz, .jp, org.uk)
    #[arg(short, long, default_value = "com")]
    tld: String,

    /// Character combination mode to scan
    #[arg(short, long, value_enum, default_value_t = ScanMode::Letters)]
    mode: ScanMode,

    /// Maximum number of concurrent DNS + WHOIS lookups (1 to 100)
    #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=100))]
    concurrency: u16,

    /// Output CSV file path [default: 2_<mode>_<tld>.csv]
    #[arg(short, long)]
    output: Option<PathBuf>,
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

/// Normalizes and validates single or multi-level extensions (e.g. ".co.nz" -> "co.nz")
fn normalize_tld(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim().trim_matches('.').to_lowercase();
    if cleaned.is_empty() {
        return Err("TLD cannot be empty.".to_string());
    }

    for label in cleaned.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "Invalid TLD '{raw}'. Examples of valid inputs: .com, .co.nz, .jp, org.uk"
            ));
        }
    }

    Ok(cleaned)
}

/// Maps single and multi-level TLDs to their authoritative WHOIS host and query format
fn build_whois_config(tld: &str) -> String {
    let root_tld = tld.rsplit('.').next().unwrap_or(tld);

    let (host, query) = match root_tld {
        "com" | "net" => ("whois.verisign-grs.com", r#"domain $addr\r\n"#),
        "org" => ("whois.pir.org", r#"$addr\r\n"#),
        "io" => ("whois.nic.io", r#"$addr\r\n"#),
        "co" => ("whois.nic.co", r#"$addr\r\n"#),
        "ai" => ("whois.nic.ai", r#"$addr\r\n"#),
        "me" => ("whois.nic.me", r#"$addr\r\n"#),
        "xyz" => ("whois.nic.xyz", r#"$addr\r\n"#),
        "dev" | "app" => ("whois.nic.google", r#"$addr\r\n"#),
        "nz" => ("whois.srs.net.nz", r#"$addr\r\n"#),
        "jp" => ("whois.jprs.jp", r#"$addr/e\r\n"#),
        "au" => ("whois.auda.org.au", r#"$addr\r\n"#),
        "uk" => ("whois.nic.uk", r#"$addr\r\n"#),
        "de" => ("whois.denic.de", r#"-T dn,ace $addr\r\n"#),
        "ca" => ("whois.cira.ca", r#"$addr\r\n"#),
        "eu" => ("whois.eu", r#"$addr\r\n"#),
        "fr" => ("whois.nic.fr", r#"$addr\r\n"#),
        "nl" => ("whois.domain-registry.nl", r#"$addr\r\n"#),
        "ch" => ("whois.nic.ch", r#"$addr\r\n"#),
        "se" => ("whois.iis.se", r#"$addr\r\n"#),
        "kr" => ("whois.kr", r#"$addr\r\n"#),
        "cn" => ("whois.cnnic.cn", r#"$addr\r\n"#),
        "in" => ("whois.nixiregistry.in", r#"$addr\r\n"#),
        _ => ("whois.iana.org", r#"$addr\r\n"#),
    };

    // If a multi-level TLD like "co.nz" is used, register both "co.nz" and "nz"
    if tld == root_tld {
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
    } else {
        format!(
            r#"{{
                "{tld}": {{
                    "host": "{host}",
                    "query": "{query}"
                }},
                "{root_tld}": {{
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
}

/// Extracts registrar (or registry holder fallback for ccTLDs like .jp) from WHOIS text
fn parse_registrar(whois_res: &str) -> String {
    let lower_full = whois_res.to_lowercase();
    if lower_full.contains("no match")
        || lower_full.contains("not found")
        || lower_full.contains("no data found")
        || lower_full.contains("220 available")
        || lower_full.contains("status: free")
    {
        return "Unregistered".to_string();
    }

    let mut lines = whois_res.lines().peekable();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();

        // Standard ICANN / SRS (.com, .net, .org, .nz, .co.nz, .au, etc.)
        if lower.starts_with("registrar:") || lower.starts_with("registrar name:") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let val = val.trim();
                if !val.is_empty() {
                    return val.to_string();
                }
            }
            // Nominet (.uk / .co.uk) places the registrar name on the indented line below "Registrar:"
            if let Some(next_line) = lines.peek() {
                let next_trimmed = next_line.trim();
                if !next_trimmed.is_empty() {
                    return next_trimmed.to_string();
                }
            }
        }

        // JPRS uses [Registrant] for general .jp and [Organization] for .co.jp / .or.jp
        for tag in ["[registrant]", "[organization]"] {
            if lower.starts_with(tag) {
                let val = trimmed[tag.len()..].trim();
                if !val.is_empty() {
                    return format!("Holder: {val}");
                }
            }
        }
    }

    "Unknown/Hidden".to_string()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let tld = normalize_tld(&cli.tld)?;
    let concurrency = usize::from(cli.concurrency);

    // Build default output filename dynamically if -o / --output wasn't passed
    let output_path = cli.output.unwrap_or_else(|| {
        let mode_label = match cli.mode {
            ScanMode::Letters => "letters",
            ScanMode::Digits => "digits",
            ScanMode::Alphanumeric => "alphanumeric",
        };
        let safe_tld = tld.replace('.', "_");
        PathBuf::from(format!("2_{mode_label}_{safe_tld}.csv"))
    });

    // 1. Initialize the Async DNS Resolver
    let resolver = Arc::new(TokioAsyncResolver::tokio(
        ResolverConfig::default(),
        ResolverOpts::default(),
    ));

    // 2. Initialize WHOIS client dynamically for the chosen TLD
    let whois_json = build_whois_config(&tld);
    let whois = Arc::new(WhoIs::from_string(&whois_json)?);

    // 3. Setup CSV Writer
    let mut wtr = Writer::from_path(&output_path)?;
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
        output_path.display()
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

                // WHOIS Lookup using Rust 2024 let-chains
                if let Ok(options) = WhoIsLookupOptions::from_string(domain.as_str())
                    && let Ok(whois_res) = whois.lookup_async(options).await
                {
                    data.registrar = parse_registrar(&whois_res);
                } else {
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
        output_path.display()
    );

    Ok(())
}
