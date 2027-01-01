//! Generated-input (fuzz) test of `channels::Catalog::parse` and
//! `Catalog::insert_index` (issue #28).
use super::{hex, mutate, Rng};
use alloc::{format, string::{String, ToString}, vec::Vec};
use spam::{
    channels::Catalog,
    repo_config::{self, Entry},
    repo_metadata,
};

fn gen_catalog(rng: &mut Rng) -> Vec<u8> {
    let pool = ["core", "extra", "community", "dev", "testing", "local-1", "a", "bad name", "order"];
    let count = rng.below(6);
    let mut names = Vec::new();
    for _ in 0..count {
        names.push(*rng.pick(&pool));
    }
    let quoted: Vec<String> = names.iter().map(|n| format!("\"{}\"", n)).collect();
    let mut out = format!("order = [{}]\n\n", quoted.join(", "));
    for name in &names {
        let scheme = rng.below(4);
        let url = match scheme {
            0 => format!("https://spam.piwo.ovh/{}", name),
            1 => format!("http://example.test/{}", name),
            2 => format!("/srv/{}", name),
            _ => format!("ftp://bad/{}", name),
        };
        let dig = if rng.below(4) == 0 {
            "nothex".to_string()
        } else {
            format!("{:064x}", rng.next())
        };
        out.push_str(&format!("[{}]\nurl = \"{}\"\nroot_sha256 = \"{}\"\n", name, url, dig));
        if scheme == 0 || rng.below(5) == 0 {
            let ca = if rng.below(5) == 0 { "relative.pem" } else { "/etc/slop/ca.pem" };
            out.push_str(&format!("ca = \"{}\"\n", ca));
        }
        if rng.below(3) == 0 {
            out.push_str(&format!("description = \"channel {}\"\n", name));
        }
        if rng.below(3) == 0 {
            out.push_str("warning = \"use with care\"\n");
        }
        out.push('\n');
    }
    out.into_bytes()
}

pub(super) fn run(rng: &mut Rng, count: u64, accepted: &mut usize) -> Result<(), String> {
    for i in 0..count {
        let mut input = gen_catalog(rng);
        if i % 2 == 1 {
            mutate(rng, &mut input);
        }
        let first = Catalog::parse(&input);
        if first != Catalog::parse(&input) {
            return Err(format!("channels nondeterministic: {}", hex(&input)));
        }
        if let Ok(cat) = first {
            *accepted += 1;
            if cat.channels.is_empty() || cat.channels.len() > repo_config::MAX_REPOSITORIES {
                return Err(format!("channels count out of bounds: {}", hex(&input)));
            }
            for (idx, ch) in cat.channels.iter().enumerate() {
                if !repo_metadata::valid_name(&ch.name) || ch.name == "order" {
                    return Err(format!("channels invalid name accepted: {}", ch.name));
                }
                if repo_config::is_https(&ch.url) != ch.ca.is_some() {
                    return Err(format!("channels https/ca mismatch: {}", ch.name));
                }
                if cat.rank(&ch.name) != Some(idx) {
                    return Err(format!("channels rank mismatch: {}", ch.name));
                }
            }
            // Inserting all catalog channels in reverse order must restore catalog order.
            let mut entries: Vec<Entry> = Vec::new();
            for ch in cat.channels.iter().rev() {
                let entry = Entry {
                    name: ch.name.clone(),
                    url: ch.url.clone(),
                    mirrors: ch.mirrors.clone(),
                    ca: None,
                    root_sha256: ch.root_sha256,
                    state: format!("s-{}", "0".repeat(32)),
                    state_sha256: [0; 32],
                    checked: 0,
                    result: repo_config::OK.into(),
                };
                let at = cat.insert_index(&entries, &entry);
                entries.insert(at, entry);
                cat.normalize(&mut entries);
            }
            let got: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            if got != cat.names() {
                return Err(format!("channels insert_index broke order: {:?} vs {:?}", got, cat.names()));
            }
            // Reversing the list and calling normalize must also restore exact catalog order.
            entries.reverse();
            cat.normalize(&mut entries);
            let got2: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            if got2 != cat.names() {
                return Err(format!("channels normalize broke order: {:?} vs {:?}", got2, cat.names()));
            }
        }
    }
    Ok(())
}
