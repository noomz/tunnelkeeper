//! Desktop notifications on Linux: `org.freedesktop.Notifications` over the session bus (§C.gui T31,
//! T55: picture, urgency, buttons).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use futures_util::StreamExt;
use tokio::sync::OnceCell;
use zbus::Variant;

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const APP: &str = "Tunnelkeeper";

/// One notification as the GUI wants it shown.
#[derive(Debug, Clone, Copy, Default)]
pub struct Post<'a> {
    pub title: &'a str,
    pub body: &'a str,
    /// A PNG the server shows as the notification's picture.
    pub image: Option<&'a Path>,
    /// Failures: shown until dismissed where the server supports it.
    pub critical: bool,
    /// (action id, label) buttons.
    pub actions: &'a [(&'a str, &'a str)],
    /// Comes back with a click (`listen`).
    pub subject: Option<&'a str>,
}

/// Keeps one session bus connection; needs a tokio runtime.
#[derive(Default)]
pub struct Notifier {
    bus: OnceCell<zbus::Connection>,
    /// Server notification id → subject, for clicks.
    subjects: Mutex<HashMap<u32, String>>,
}

/// Bounds the id → subject map; clicks on older notifications are dropped.
const KEEP: usize = 64;

impl Notifier {
    async fn bus(&self) -> Result<&zbus::Connection, String> {
        self.bus
            .get_or_try_init(zbus::Connection::session)
            .await
            .map_err(|e| format!("session bus: {e}"))
    }

    /// Posts one notification. Title and body are plain text: some servers read the body as markup.
    pub async fn notify(&self, title: &str, body: &str) -> Result<(), String> {
        self.notify_with(&Post {
            title,
            body,
            ..Post::default()
        })
        .await
    }

    pub async fn notify_with(&self, p: &Post<'_>) -> Result<(), String> {
        let bus = self.bus().await?;
        let mut hints: HashMap<&str, Variant<'_>> =
            HashMap::from([("desktop-entry", Variant::from("tunnelkeeper-gui"))]);
        let image = p.image.and_then(Path::to_str).map(str::to_owned);
        if let Some(path) = &image {
            hints.insert("image-path", Variant::from(path.as_str()));
        }
        hints.insert("urgency", Variant::from(if p.critical { 2u8 } else { 1u8 }));
        let actions: Vec<&str> = p
            .actions
            .iter()
            .flat_map(|(id, label)| [*id, *label])
            .collect();
        let reply = bus
            .call_method(
                Some(SERVICE),
                PATH,
                Some(SERVICE),
                "Notify",
                &(
                    APP,
                    0u32,
                    "tunnelkeeper-gui",
                    p.title,
                    escape(p.body),
                    actions,
                    hints,
                    -1i32,
                ),
            )
            .await
            .map_err(|e| format!("notification: {e}"))?;
        if let (Some(s), Ok(id)) = (p.subject, reply.body().deserialize::<u32>()) {
            let mut map = self.subjects.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= KEEP {
                map.clear();
            }
            map.insert(id, s.to_owned());
        }
        Ok(())
    }

    /// Runs until the bus goes away: each button click on one of our notifications reaches `f`
    /// as (action id, subject); `"default"` is the notification itself.
    pub async fn listen(&self, f: impl Fn(String, String)) -> Result<(), String> {
        let bus = self.bus().await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(SERVICE)
            .member("ActionInvoked")
            .build()
            .map_err(|e| format!("match rule: {e}"))?;
        let mut stream = zbus::MessageStream::for_match_rule(rule, bus, None)
            .await
            .map_err(|e| format!("subscribe: {e}"))?;
        while let Some(Ok(msg)) = stream.next().await {
            let Ok((id, action)) = msg.body().deserialize::<(u32, String)>() else {
                continue;
            };
            let subject = self
                .subjects
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .cloned();
            if let Some(s) = subject {
                f(action, s);
            }
        }
        Ok(())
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
