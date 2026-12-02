//! Desktop notifications on Linux: `org.freedesktop.Notifications` over the session bus (§C.gui T31).

use std::collections::HashMap;

use tokio::sync::OnceCell;
use zbus::Variant;

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const APP: &str = "Tunnelkeeper";

/// Keeps one session bus connection; needs a tokio runtime.
#[derive(Default)]
pub struct Notifier {
    bus: OnceCell<zbus::Connection>,
}

impl Notifier {
    /// Posts one notification. Title and body are plain text: some servers read the body as markup.
    pub async fn notify(&self, title: &str, body: &str) -> Result<(), String> {
        let bus = self
            .bus
            .get_or_try_init(zbus::Connection::session)
            .await
            .map_err(|e| format!("session bus: {e}"))?;
        let hints: HashMap<&str, Variant<'_>> =
            HashMap::from([("desktop-entry", Variant::from("tunnelkeeper-gui"))]);
        let actions: [&str; 0] = [];
        bus.call_method(
            Some(SERVICE),
            PATH,
            Some(SERVICE),
            "Notify",
            &(
                APP,
                0u32,
                "tunnelkeeper-gui",
                title,
                escape(body),
                actions,
                hints,
                -1i32,
            ),
        )
        .await
        .map(drop)
        .map_err(|e| format!("notification: {e}"))
    }
}

fn escape(body: &str) -> String {
    body.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    #[test]
    fn body_markup_is_escaped() {
        assert_eq!(
            super::escape("<b>a & b</b>"),
            "&lt;b&gt;a &amp; b&lt;/b&gt;"
        );
    }
}
