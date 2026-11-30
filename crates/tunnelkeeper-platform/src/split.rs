//! The `/0` split both OSes use (§C.arch T18, T19): a default route is
//! installed as its two `/1` halves so the system's own default stays.

use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// `/0` → its two `/1` halves; anything else as is.
pub(crate) fn halves(dest: IpNet) -> Vec<IpNet> {
    match dest {
        IpNet::V4(n) if n.prefix_len() == 0 => vec![
            Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 1)
                .expect("/1")
                .into(),
            Ipv4Net::new(Ipv4Addr::new(128, 0, 0, 0), 1)
                .expect("/1")
                .into(),
        ],
        IpNet::V6(n) if n.prefix_len() == 0 => vec![
            Ipv6Net::new("::".parse().expect("ip"), 1)
                .expect("/1")
                .into(),
            Ipv6Net::new("8000::".parse().expect("ip"), 1)
                .expect("/1")
                .into(),
        ],
        other => vec![other.trunc()],
    }
}
