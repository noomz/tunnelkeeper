//! The `engine-hook` report (openconnect `--script`, T25, I.cli): one JSON
//! line `{name: value}` of the allowlisted vpnc-script env, written by
//! `tunnelkeeper engine-hook` to fd `TUNNELKEEPER_HOOK_FD`, read by the
//! openconnect adapter. The hook only reports; it changes nothing (V2).

use std::collections::BTreeMap;

/// Names passed as they are.
const NAMES: &[&str] = &[
    "reason",
    "TUNDEV",
    "VPNGATEWAY",
    "CISCO_DEF_DOMAIN",
    "CISCO_SPLIT_DNS",
];
/// Name prefixes passed (address, netmask, DNS, split lists).
const PREFIXES: &[&str] = &[
    "INTERNAL_IP4_",
    "INTERNAL_IP6_",
    "CISCO_SPLIT_INC",
    "CISCO_IPV6_SPLIT_INC",
    "CISCO_SPLIT_EXC",
];

/// One hook run: allowlisted names only.
pub type Report = BTreeMap<String, String>;

/// Whether the hook may pass `name` on. Everything else in the script env
/// (`PATH`, openconnect's own vars, anything a Gateway could fill freely)
/// stays out.
pub fn allowed(name: &str) -> bool {
    NAMES.contains(&name) || PREFIXES.iter().any(|p| name.starts_with(p))
}

/// The line the hook writes: allowlisted vars as a JSON object, then `\n`.
pub fn encode(vars: impl IntoIterator<Item = (String, String)>) -> String {
    let report: Report = vars.into_iter().filter(|(k, _)| allowed(k)).collect();
    let mut line = serde_json::to_string(&report).expect("string map serializes");
    line.push('\n');
    line
}

/// One line from the hook pipe. Names off the allowlist are dropped (the
/// hook is ours, but the pipe is reachable by every hook openconnect runs).
pub fn decode(line: &str) -> Result<Report, String> {
    let mut report: Report = serde_json::from_str(line).map_err(|e| e.to_string())?;
    report.retain(|k, _| allowed(k));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn only_allowlisted_names_pass() {
        let line = encode(vars(&[
            ("reason", "connect"),
            ("TUNDEV", "utun7"),
            ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
            ("INTERNAL_IP4_DNS", "10.0.0.53"),
            ("CISCO_SPLIT_INC", "1"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.1.0.0"),
            ("CISCO_IPV6_SPLIT_INC_0_ADDR", "fd00::"),
            ("CISCO_SPLIT_EXC_0_ADDR", "10.1.9.0"),
            ("CISCO_DEF_DOMAIN", "corp.example"),
            ("PATH", "/usr/bin"),
            ("COOKIE", "authcookie=secret"),
            ("CISCO_BANNER", "hello"),
            ("reasonX", "x"),
        ]));
        assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
        let report = decode(&line).unwrap();
        let names: Vec<&str> = report.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "CISCO_DEF_DOMAIN",
                "CISCO_IPV6_SPLIT_INC_0_ADDR",
                "CISCO_SPLIT_EXC_0_ADDR",
                "CISCO_SPLIT_INC",
                "CISCO_SPLIT_INC_0_ADDR",
                "INTERNAL_IP4_ADDRESS",
                "INTERNAL_IP4_DNS",
                "TUNDEV",
                "reason",
            ]
        );
        assert_eq!(report["reason"], "connect");
    }

    #[test]
    fn decode_drops_foreign_names_and_rejects_junk() {
        let report = decode(r#"{"reason":"connect","COOKIE":"x"}"#).unwrap();
        assert_eq!(report.len(), 1);
        assert!(decode("not json").is_err());
        assert!(decode(r#"{"reason":1}"#).is_err());
    }
}
