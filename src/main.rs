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

        if lower.starts_with("registrar:") || lower.starts_with("registrar name:") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let val = val.trim();
                if !val.is_empty() {
                    return val.to_string();
                }
            }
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
