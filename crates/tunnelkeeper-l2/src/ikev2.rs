//! The LAN Gateway host's IKEv2 responder (ci/l2/local.sh, T44): its
//! credentials (the same literals local.sh starts it with) and Profile.

use tunnelkeeper_l1::drive::Answers;

use crate::host::NetState;

pub const USER: &str = "alice";
pub const PASS: &str = "l2-secret-Ev2mK8rT";
pub const PSK: &str = "l2-psk-Wd4nB6yQ";

pub fn profile(gw: &str, remote_id: &str, routes: &[&str], domain: &str) -> String {
    let routes: Vec<String> = routes.iter().map(|r| format!("\"{r}\"")).collect();
    format!(
        "version = 1\nprotocol = \"ipsec\"\ngateway = \"{gw}\"\nroutes = [{}]\n\
         dns_domains = [\"{domain}\"]\n[ipsec]\nike = \"v2\"\nauth = \"psk+eap\"\n\
         ike_proposals = [\"aes256-sha256-ecp256\"]\nesp_proposals = [\"aes256-sha256\"]\n\
         remote_id = \"{remote_id}\"\n",
        routes.join(", "),
    )
}

pub fn creds() -> Answers {
    Answers::new(&[("psk", PSK), ("username", USER), ("password", PASS)])
}

/// The Daemon's Gateway pin: a host route to `gw` through a router.
pub fn pinned(s: &NetState, gw: &str) -> bool {
    s.routes
        .iter()
        .any(|(dest, via, _)| dest == gw && !via.starts_with("link#"))
}
