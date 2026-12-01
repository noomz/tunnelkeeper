//! `tunnelkeeper hip-report` (I.cli, T25): openconnect's `--csd-wrapper`
//! for GlobalProtect HIP. openconnect execs it with
//! `--client-ip A [--client-ipv6 B] --md5 M --client-os OS` (patch 0001 moves
//! the cookie out of argv into env `COOKIE`) and reads a HIP report from
//! stdout; non-zero exit = HIP failed. The report is a fixed template (no XML
//! crate), values escaped; layout follows openconnect's `trojans/hipreport.sh`.

use std::io::Write;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// First argv words openconnect's HIP call can start with (patched: no
/// `--cookie` first).
pub const FIRST_ARGS: &[&str] = &["--client-ip", "--client-ipv6", "--md5"];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub md5: String,
    pub os: String,
}

pub fn parse(args: &[&str]) -> Result<Args, String> {
    let mut out = Args {
        os: "Windows".into(),
        ..Args::default()
    };
    let mut md5 = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .ok_or_else(|| format!("{flag}: value missing"))?
            .to_string();
        match *flag {
            "--client-ip" => out.ip = Some(value),
            "--client-ipv6" => out.ipv6 = Some(value),
            "--md5" => md5 = Some(value),
            "--client-os" => out.os = value,
            // Includes `--cookie`: an unpatched Engine; refuse.
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    out.md5 = md5.ok_or("--md5 missing")?;
    if out.ip.is_none() && out.ipv6.is_none() {
        return Err("--client-ip or --client-ipv6 missing".into());
    }
    Ok(out)
}

pub fn hip_report(args: &[&str]) -> ExitCode {
    let result = parse(args).and_then(|a| {
        let cookie = std::env::var("COOKIE").map_err(|_| "COOKIE unset".to_string())?;
        let app = std::env::var("APP_VERSION").ok();
        let host = Host::this_machine(&a.os);
        Ok(report(
            &a,
            &cookie,
            app.as_deref(),
            &host,
            SystemTime::now(),
        ))
    });
    match result {
        Ok(xml) => match std::io::stdout().write_all(xml.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tunnelkeeper hip-report: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("tunnelkeeper hip-report: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What the report says about this machine.
#[derive(Debug)]
pub struct Host {
    mac: bool,
    os_version: String,
}

impl Host {
    /// `os` as openconnect names it: `Mac` → macOS arm (real version, as
    /// upstream's `sw_vers`), anything else → Linux arm with upstream's fixed
    /// values (the only ones known to pass Gateway HIP checks).
    pub fn this_machine(os: &str) -> Self {
        let mac = os == "Mac";
        let os_version = if mac {
            macos_version().unwrap_or_else(|| "10.16.0".into())
        } else {
            String::new()
        };
        Self { mac, os_version }
    }
}

/// `ProductVersion` from SystemVersion.plist, by plain string search.
fn macos_version() -> Option<String> {
    let plist = std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
    let after = plist.split_once("<key>ProductVersion</key>")?.1;
    let value = after.split_once("<string>")?.1.split_once("</string>")?.0;
    Some(value.trim().to_owned())
}

/// `user`, `domain`, `computer` from the GP auth cookie (URL-encoded
/// `k=v&...`).
fn cookie_field(cookie: &str, key: &str) -> String {
    cookie
        .split('&')
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
        .map(percent_decode)
        .unwrap_or_default()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// XML text and attribute escape.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// UTC civil date from Unix seconds (days-from-civil inverse).
fn utc(now: SystemTime) -> (i64, u32, u32, u32, u32, u32) {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    let rem = rem as u32;
    (year, month, day, rem / 3600, rem / 60 % 60, rem % 60)
}

const HOST_ID: &str = "deadbeef-dead-beef-dead-beefdeadbeef";

/// The HIP report XML.
pub fn report(
    args: &Args,
    cookie: &str,
    app_version: Option<&str>,
    host: &Host,
    now: SystemTime,
) -> String {
    let (y, mo, d, h, mi, s) = utc(now);
    let now_s = format!("{mo:02}/{d:02}/{y} {h:02}:{mi:02}:{s:02}");
    let user = esc(&cookie_field(cookie, "user"));
    let domain = esc(&cookie_field(cookie, "domain"));
    let computer = esc(&cookie_field(cookie, "computer"));
    let ip = esc(args.ip.as_deref().unwrap_or(""));
    let ipv6 = esc(args.ipv6.as_deref().unwrap_or(""));
    let md5 = esc(&args.md5);
    let app = esc(app_version.unwrap_or("5.1.5-8"));
    let ver = esc(&host.os_version);
    let (os, vendor, nic) = if host.mac {
        (format!("Apple Mac OS X {ver}"), "Apple", "en0")
    } else {
        ("Linux Fedora 32".to_owned(), "Linux", "virbr0")
    };
    let categories = if host.mac {
        MAC_CATEGORIES
    } else {
        LINUX_CATEGORIES
    }
    .replace("{MONTH}", &format!("{mo:02}"))
    .replace("{DAY}", &format!("{d:02}"))
    .replace("{YEAR}", &y.to_string())
    .replace("{OS_VERSION}", &ver);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<hip-report name="hip-report">
	<md5-sum>{md5}</md5-sum>
	<user-name>{user}</user-name>
	<domain>{domain}</domain>
	<host-name>{computer}</host-name>
	<host-id>{HOST_ID}</host-id>
	<ip-address>{ip}</ip-address>
	<ipv6-address>{ipv6}</ipv6-address>
	<generate-time>{now_s}</generate-time>
	<hip-report-version>4</hip-report-version>
	<categories>
		<entry name="host-info">
			<client-version>{app}</client-version>
			<os>{os}</os>
			<os-vendor>{vendor}</os-vendor>
			<domain>{domain}.internal</domain>
			<host-name>{computer}</host-name>
			<host-id>{HOST_ID}</host-id>
			<network-interface>
				<entry name="{nic}">
					<description>{nic}</description>
					<mac-address>01-02-03-00-00-01</mac-address>
					<ip-address>
						<entry name="{ip}"/>
					</ip-address>
					<ipv6-address>
						<entry name="{ipv6}"/>
					</ipv6-address>
				</entry>
			</network-interface>
		</entry>
{categories}		<entry name="data-loss-prevention">
			<list/>
		</entry>
	</categories>
</hip-report>
"#
    )
}

const MAC_CATEGORIES: &str = r#"		<entry name="anti-malware">
			<list>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="Xprotect" version="2167" defver="235000000000000" engver="" datemon="{MONTH}" dateday="{DAY}" dateyear="{YEAR}" prodType="3" osType="4"/>
						<real-time-protection>yes</real-time-protection>
						<last-full-scan-time>n/a</last-full-scan-time>
					</ProductInfo>
				</entry>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="Gatekeeper" version="{OS_VERSION}" defver="" engver="" datemon="{MONTH}" dateday="{DAY}" dateyear="{YEAR}" prodType="3" osType="4"/>
						<real-time-protection>yes</real-time-protection>
						<last-full-scan-time>n/a</last-full-scan-time>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="disk-backup">
			<list>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="Time Machine" version="1.3"/>
						<last-backup-time>n/a</last-backup-time>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="disk-encryption">
			<list>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="FileVault" version="{OS_VERSION}"/>
						<drives>
							<entry>
								<drive-name>Macintosh HD</drive-name>
								<enc-state>encrypted</enc-state>
							</entry>
							<entry>
								<drive-name>Data</drive-name>
								<enc-state>encrypted</enc-state>
							</entry>
							<entry>
								<drive-name>All</drive-name>
								<enc-state>encrypted</enc-state>
							</entry>
						</drives>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="firewall">
			<list>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="Mac OS X Builtin Firewall" version="{OS_VERSION}"/>
						<is-enabled>yes</is-enabled>
					</ProductInfo>
				</entry>
				<entry>
					<ProductInfo>
						<Prod vendor="OpenBSD" name="Packet Filter" version="{OS_VERSION}"/>
						<is-enabled>no</is-enabled>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="patch-management">
			<list>
				<entry>
					<ProductInfo>
						<Prod vendor="Apple Inc." name="Software Update" version="3.0"/>
						<is-enabled>yes</is-enabled>
					</ProductInfo>
				</entry>
			</list>
			<missing-patches>
			</missing-patches>
		</entry>
"#;

const LINUX_CATEGORIES: &str = r#"		<entry name="anti-malware">
			<list/>
		</entry>
		<entry name="disk-backup">
			<list/>
		</entry>
		<entry name="disk-encryption">
			<list>
				<entry>
					<ProductInfo>
						<Prod name="cryptsetup" version="2.3.3" vendor="GitLab Inc.">
						</Prod>
						<drives>
							<entry>
								<drive-name>/</drive-name>
								<enc-state>encrypted</enc-state>
							</entry>
						</drives>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="firewall">
			<list>
				<entry>
					<ProductInfo>
						<Prod name="IPTables" version="1.8.4" vendor="IPTables">
						</Prod>
						<is-enabled>no</is-enabled>
					</ProductInfo>
				</entry>
				<entry>
					<ProductInfo>
						<Prod name="nftables" version="0.9.3" vendor="The Netfilter Project">
						</Prod>
						<is-enabled>n/a</is-enabled>
					</ProductInfo>
				</entry>
			</list>
		</entry>
		<entry name="patch-management">
			<list>
				<entry>
					<ProductInfo>
						<Prod name="Dandified Yum" version="4.2.23" vendor="Red Hat, Inc.">
						</Prod>
						<is-enabled>yes</is-enabled>
					</ProductInfo>
				</entry>
			</list>
			<missing-patches/>
		</entry>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_openconnect_hip_argv() {
        let a = parse(&[
            "--client-ip",
            "10.0.0.2",
            "--md5",
            "abc",
            "--client-os",
            "Mac",
        ])
        .unwrap();
        assert_eq!(
            a,
            Args {
                ip: Some("10.0.0.2".into()),
                ipv6: None,
                md5: "abc".into(),
                os: "Mac".into()
            }
        );
        // Unpatched Engine (cookie in argv), missing values, missing fields.
        assert!(parse(&["--cookie", "user=x", "--client-ip", "1.2.3.4", "--md5", "m"]).is_err());
        assert!(parse(&["--client-ip"]).is_err());
        assert!(parse(&["--client-ip", "1.2.3.4"]).is_err());
        assert!(parse(&["--md5", "m"]).is_err());
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(UNIX_EPOCH), (1970, 1, 1, 0, 0, 0));
        // 2024-02-29T23:59:58Z (leap day).
        let t = UNIX_EPOCH + Duration::from_secs(1_709_251_198);
        assert_eq!(utc(t), (2024, 2, 29, 23, 59, 58));
        let t = UNIX_EPOCH + Duration::from_secs(1_798_761_599);
        assert_eq!(utc(t), (2026, 12, 31, 23, 59, 59));
    }

    #[test]
    fn report_fills_and_escapes_cookie_fields() {
        let args = Args {
            ip: Some("10.0.0.2".into()),
            ipv6: None,
            md5: "d41d8".into(),
            os: "Linux".into(),
        };
        let host = Host::this_machine("Linux");
        let cookie =
            "authcookie=SECRET&portal=gw&user=a%40b.example&domain=CORP%3C1%3E&computer=box";
        let t = UNIX_EPOCH + Duration::from_secs(1_709_251_198);
        let xml = report(&args, cookie, None, &host, t);
        assert!(xml.contains("<md5-sum>d41d8</md5-sum>"));
        assert!(xml.contains("<user-name>a@b.example</user-name>"));
        assert!(xml.contains("<domain>CORP&lt;1&gt;</domain>"));
        assert!(xml.contains("<host-name>box</host-name>"));
        assert!(xml.contains("<ip-address>10.0.0.2</ip-address>"));
        assert!(xml.contains("<generate-time>02/29/2024 23:59:58</generate-time>"));
        assert!(xml.contains("<client-version>5.1.5-8</client-version>"));
        assert!(xml.contains("<os>Linux Fedora 32</os>"));
        assert!(xml.contains(r#"name="Dandified Yum""#) && xml.contains(r#"name="IPTables""#));
        assert!(!xml.contains("SECRET"), "cookie itself never in the report");
        let mac = Host {
            mac: true,
            os_version: "15.1".into(),
        };
        let xml = report(&args, cookie, Some("6.2.0"), &mac, t);
        assert!(xml.contains("<os>Apple Mac OS X 15.1</os>"));
        assert!(xml.contains(r#"name="FileVault" version="15.1""#));
        assert!(xml.contains(r#"datemon="02" dateday="29" dateyear="2024""#));
        assert!(xml.contains("<client-version>6.2.0</client-version>"));
        assert!(!xml.contains('{'), "every placeholder filled");
    }
}
