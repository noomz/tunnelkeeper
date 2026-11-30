//! VICI, charon's control protocol (strongSwan
//! `src/libcharon/plugins/vici/README.md`). A frame is a 4-byte big-endian
//! length, then the packet: type byte, a name (u8 length) for named types,
//! then a message of typed elements. The Daemon parses only this from charon
//! (V14). Values may be secrets (`load-shared`, V5/V7): every buffer is
//! zeroed on drop and `Debug` never prints a value.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

/// charon's segment limit.
pub const MAX_FRAME: usize = 512 * 1024;
/// Deepest section nesting accepted from charon.
const MAX_DEPTH: usize = 32;

const CMD_REQUEST: u8 = 0;
const CMD_RESPONSE: u8 = 1;
const CMD_UNKNOWN: u8 = 2;
const EVENT_REGISTER: u8 = 3;
const EVENT_UNREGISTER: u8 = 4;
const EVENT_CONFIRM: u8 = 5;
const EVENT_UNKNOWN: u8 = 6;
const EVENT: u8 = 7;

const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

pub type Bytes = Zeroizing<Vec<u8>>;

#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Str(Bytes),
    List(Vec<Bytes>),
    Section(Message),
}

/// Ordered key → value tree. Keys repeat only if the sender repeats them.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Message(Vec<(String, Value)>);

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str(v) => write!(f, "<{} bytes>", v.len()),
            Self::List(items) => write!(f, "[{} items]", items.len()),
            Self::Section(m) => m.fmt(f),
        }
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

fn bytes(v: impl AsRef<[u8]>) -> Bytes {
    Zeroizing::new(v.as_ref().to_vec())
}

#[derive(Debug)]
pub enum ViciError {
    Io(io::Error),
    /// charon sent bytes that are not VICI.
    Malformed(&'static str),
    /// A name over 255 bytes or a value over 65535 bytes, or a frame over
    /// [`MAX_FRAME`].
    TooLarge,
    /// The connection closed before the answer came.
    Closed,
    UnknownCommand(String),
    UnknownEvent(String),
    /// `success = no`; charon's `errmsg`.
    Failed(String),
}

impl fmt::Display for ViciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "vici: {e}"),
            Self::Malformed(what) => write!(f, "vici: malformed {what}"),
            Self::TooLarge => f.write_str("vici: element too large"),
            Self::Closed => f.write_str("vici: connection closed"),
            Self::UnknownCommand(c) => write!(f, "vici: unknown command {c}"),
            Self::UnknownEvent(e) => write!(f, "vici: unknown event {e}"),
            Self::Failed(m) => write!(f, "vici: {m}"),
        }
    }
}

impl std::error::Error for ViciError {}

impl From<io::Error> for ViciError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn kv(mut self, key: &str, value: impl AsRef<[u8]>) -> Self {
        self.0.push((key.to_owned(), Value::Str(bytes(value))));
        self
    }

    pub fn list<S: AsRef<[u8]>>(mut self, key: &str, items: impl IntoIterator<Item = S>) -> Self {
        let items = items.into_iter().map(bytes).collect();
        self.0.push((key.to_owned(), Value::List(items)));
        self
    }

    pub fn section(mut self, key: &str, section: Message) -> Self {
        self.0.push((key.to_owned(), Value::Section(section)));
        self
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// A key-value as UTF-8.
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Str(v) => std::str::from_utf8(v).ok(),
            _ => None,
        }
    }

    /// A list's UTF-8 items; others skipped. Missing key → empty.
    pub fn strs(&self, key: &str) -> Vec<&str> {
        match self.get(key) {
            Some(Value::List(items)) => items
                .iter()
                .filter_map(|i| std::str::from_utf8(i).ok())
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn sub(&self, key: &str) -> Option<&Message> {
        match self.get(key)? {
            Value::Section(m) => Some(m),
            _ => None,
        }
    }

    /// Sections only, in order: the IKE_SAs of an event, the CHILD_SAs of one.
    pub fn sections(&self) -> impl Iterator<Item = (&str, &Message)> {
        self.entries().filter_map(|(k, v)| match v {
            Value::Section(m) => Some((k, m)),
            _ => None,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ViciError> {
        for (key, value) in &self.0 {
            match value {
                Value::Str(v) => {
                    out.push(KEY_VALUE);
                    put_name(out, key)?;
                    put_value(out, v)?;
                }
                Value::List(items) => {
                    out.push(LIST_START);
                    put_name(out, key)?;
                    for item in items {
                        out.push(LIST_ITEM);
                        put_value(out, item)?;
                    }
                    out.push(LIST_END);
                }
                Value::Section(m) => {
                    out.push(SECTION_START);
                    put_name(out, key)?;
                    m.encode(out)?;
                    out.push(SECTION_END);
                }
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ViciError> {
        let mut r = Reader { buf, pos: 0 };
        let mut stack: Vec<(String, Message)> = Vec::new();
        let mut cur = Message::new();
        let mut list: Option<(String, Vec<Bytes>)> = None;
        while let Some(t) = r.byte() {
            if let Some((_, items)) = list.as_mut() {
                match t {
                    LIST_ITEM => items.push(r.value()?),
                    LIST_END => {
                        let (k, items) = list.take().expect("in list");
                        cur.0.push((k, Value::List(items)));
                    }
                    _ => return Err(ViciError::Malformed("list")),
                }
                continue;
            }
            match t {
                SECTION_START => {
                    if stack.len() >= MAX_DEPTH {
                        return Err(ViciError::Malformed("nesting"));
                    }
                    let name = r.name()?;
                    stack.push((name, std::mem::take(&mut cur)));
                }
                SECTION_END => {
                    let (name, mut parent) =
                        stack.pop().ok_or(ViciError::Malformed("section end"))?;
                    parent
                        .0
                        .push((name, Value::Section(std::mem::take(&mut cur))));
                    cur = parent;
                }
                KEY_VALUE => {
                    let name = r.name()?;
                    let value = r.value()?;
                    cur.0.push((name, Value::Str(value)));
                }
                LIST_START => list = Some((r.name()?, Vec::new())),
                _ => return Err(ViciError::Malformed("element")),
            }
        }
        if list.is_some() || !stack.is_empty() {
            return Err(ViciError::Malformed("unterminated"));
        }
        Ok(cur)
    }
}

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<(), ViciError> {
    let len = u8::try_from(name.len()).map_err(|_| ViciError::TooLarge)?;
    out.push(len);
    out.extend_from_slice(name.as_bytes());
    Ok(())
}

fn put_value(out: &mut Vec<u8>, v: &[u8]) -> Result<(), ViciError> {
    let len = u16::try_from(v.len()).map_err(|_| ViciError::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(v);
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Result<&[u8], ViciError> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len());
        let end = end.ok_or(ViciError::Malformed("truncated"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn name(&mut self) -> Result<String, ViciError> {
        let n = self.byte().ok_or(ViciError::Malformed("truncated"))? as usize;
        let s = self.take(n)?;
        String::from_utf8(s.to_vec()).map_err(|_| ViciError::Malformed("name"))
    }

    fn value(&mut self) -> Result<Bytes, ViciError> {
        let len = self.take(2)?;
        let n = u16::from_be_bytes([len[0], len[1]]) as usize;
        Ok(bytes(self.take(n)?))
    }
}

/// One VICI packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Request(String, Message),
    Response(Message),
    UnknownCommand,
    Register(String),
    Unregister(String),
    Confirm,
    UnknownEvent,
    Event(String, Message),
}

impl Packet {
    /// The whole frame, length prefix included.
    pub fn encode(&self) -> Result<Bytes, ViciError> {
        let mut out = Zeroizing::new(vec![0u8; 4]);
        let (t, name, msg) = match self {
            Self::Request(n, m) => (CMD_REQUEST, Some(n), Some(m)),
            Self::Response(m) => (CMD_RESPONSE, None, Some(m)),
            Self::UnknownCommand => (CMD_UNKNOWN, None, None),
            Self::Register(n) => (EVENT_REGISTER, Some(n), None),
            Self::Unregister(n) => (EVENT_UNREGISTER, Some(n), None),
            Self::Confirm => (EVENT_CONFIRM, None, None),
            Self::UnknownEvent => (EVENT_UNKNOWN, None, None),
            Self::Event(n, m) => (EVENT, Some(n), Some(m)),
        };
        out.push(t);
        if let Some(name) = name {
            put_name(&mut out, name)?;
        }
        if let Some(msg) = msg {
            msg.encode(&mut out)?;
        }
        let len = out.len() - 4;
        if len > MAX_FRAME {
            return Err(ViciError::TooLarge);
        }
        out[..4].copy_from_slice(&(len as u32).to_be_bytes());
        Ok(out)
    }

    /// One packet, without the length prefix.
    pub fn decode(buf: &[u8]) -> Result<Self, ViciError> {
        let mut r = Reader { buf, pos: 0 };
        let t = r.byte().ok_or(ViciError::Malformed("packet"))?;
        let named = matches!(t, CMD_REQUEST | EVENT_REGISTER | EVENT_UNREGISTER | EVENT);
        let name = if named { Some(r.name()?) } else { None };
        let rest = &buf[r.pos..];
        let msg = || Message::decode(rest);
        let none = |p: Packet| {
            if rest.is_empty() {
                Ok(p)
            } else {
                Err(ViciError::Malformed("packet"))
            }
        };
        match (t, name) {
            (CMD_REQUEST, Some(n)) => Ok(Self::Request(n, msg()?)),
            (CMD_RESPONSE, _) => Ok(Self::Response(msg()?)),
            (CMD_UNKNOWN, _) => none(Self::UnknownCommand),
            (EVENT_REGISTER, Some(n)) => none(Self::Register(n)),
            (EVENT_UNREGISTER, Some(n)) => none(Self::Unregister(n)),
            (EVENT_CONFIRM, _) => none(Self::Confirm),
            (EVENT_UNKNOWN, _) => none(Self::UnknownEvent),
            (EVENT, Some(n)) => Ok(Self::Event(n, msg()?)),
            _ => Err(ViciError::Malformed("packet type")),
        }
    }
}

/// Reads one frame; `None` at a clean end of stream.
pub async fn read_packet<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Packet>, ViciError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(ViciError::TooLarge);
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf).await?;
    Packet::decode(&buf).map(Some)
}

enum Answer {
    Response(Message),
    UnknownCommand,
    Confirm,
    UnknownEvent,
}

type Pending = Arc<std::sync::Mutex<VecDeque<oneshot::Sender<Answer>>>>;

/// A VICI connection. charon answers requests in order; events it streams
/// go to the receiver [`Client::connect`] returns, which ends with the
/// connection.
pub struct Client {
    writer: Mutex<OwnedWriteHalf>,
    pending: Pending,
    reader: AbortHandle,
}

pub type Events = mpsc::UnboundedReceiver<(String, Message)>;

impl Client {
    pub async fn connect(path: &Path) -> io::Result<(Self, Events)> {
        Ok(Self::from_stream(UnixStream::connect(path).await?))
    }

    pub fn from_stream(stream: UnixStream) -> (Self, Events) {
        let (mut read, writer) = stream.into_split();
        let pending: Pending = Arc::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = pending.clone();
        let reader = tokio::spawn(async move {
            loop {
                let answer = match read_packet(&mut read).await {
                    Ok(Some(Packet::Event(name, msg))) => {
                        let _ = tx.send((name, msg));
                        continue;
                    }
                    Ok(Some(Packet::Response(m))) => Answer::Response(m),
                    Ok(Some(Packet::UnknownCommand)) => Answer::UnknownCommand,
                    Ok(Some(Packet::Confirm)) => Answer::Confirm,
                    Ok(Some(Packet::UnknownEvent)) => Answer::UnknownEvent,
                    Ok(Some(_)) => {
                        tracing::warn!("vici: unexpected packet from charon");
                        break;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "vici: read failed");
                        break;
                    }
                };
                let next = waiting
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pop_front();
                match next {
                    Some(sender) => {
                        let _ = sender.send(answer);
                    }
                    None => {
                        tracing::warn!("vici: answer with no request");
                        break;
                    }
                }
            }
            // Requests still waiting see `Closed`.
            waiting.lock().unwrap_or_else(|p| p.into_inner()).clear();
        })
        .abort_handle();
        let client = Self {
            writer: Mutex::new(writer),
            pending,
            reader,
        };
        (client, rx)
    }

    async fn exchange(&self, packet: Packet) -> Result<Answer, ViciError> {
        let frame = packet.encode()?;
        let (tx, rx) = oneshot::channel();
        {
            // Queued and written under one lock: answers come in write order.
            let mut writer = self.writer.lock().await;
            self.pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push_back(tx);
            writer.write_all(&frame).await?;
        }
        rx.await.map_err(|_| ViciError::Closed)
    }

    /// Raw command; the response message as charon sent it.
    pub async fn request(&self, command: &str, msg: Message) -> Result<Message, ViciError> {
        match self
            .exchange(Packet::Request(command.to_owned(), msg))
            .await?
        {
            Answer::Response(m) => Ok(m),
            Answer::UnknownCommand => Err(ViciError::UnknownCommand(command.to_owned())),
            _ => Err(ViciError::Malformed("answer")),
        }
    }

    /// Command whose response carries `success`; `no` → [`ViciError::Failed`].
    pub async fn call(&self, command: &str, msg: Message) -> Result<Message, ViciError> {
        let m = self.request(command, msg).await?;
        if m.str("success") == Some("yes") {
            Ok(m)
        } else {
            let why = m.str("errmsg").unwrap_or("no reason given").to_owned();
            Err(ViciError::Failed(format!("{command}: {why}")))
        }
    }

    pub async fn register(&self, event: &str) -> Result<(), ViciError> {
        match self.exchange(Packet::Register(event.to_owned())).await? {
            Answer::Confirm => Ok(()),
            Answer::UnknownEvent => Err(ViciError::UnknownEvent(event.to_owned())),
            _ => Err(ViciError::Malformed("answer")),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// README "Encoding example", byte for byte.
    const README: &[u8] = &[
        3, 4, b'k', b'e', b'y', b'1', 0, 6, b'v', b'a', b'l', b'u', b'e', b'1', //
        1, 8, b's', b'e', b'c', b't', b'i', b'o', b'n', b'1', //
        1, 11, b's', b'u', b'b', b'-', b's', b'e', b'c', b't', b'i', b'o', b'n', //
        3, 4, b'k', b'e', b'y', b'2', 0, 6, b'v', b'a', b'l', b'u', b'e', b'2', //
        2,    //
        4, 5, b'l', b'i', b's', b't', b'1', //
        5, 0, 5, b'i', b't', b'e', b'm', b'1', //
        5, 0, 5, b'i', b't', b'e', b'm', b'2', //
        6, 2,
    ];

    fn readme_msg() -> Message {
        Message::new().kv("key1", "value1").section(
            "section1",
            Message::new()
                .section("sub-section", Message::new().kv("key2", "value2"))
                .list("list1", ["item1", "item2"]),
        )
    }

    #[test]
    fn readme_example_encodes_and_decodes() {
        let mut out = Vec::new();
        readme_msg().encode(&mut out).unwrap();
        assert_eq!(out, README);
        let back = Message::decode(README).unwrap();
        assert_eq!(back, readme_msg());
        let s1 = back.sub("section1").unwrap();
        assert_eq!(s1.strs("list1"), ["item1", "item2"]);
        assert_eq!(s1.sub("sub-section").unwrap().str("key2"), Some("value2"));
    }

    #[test]
    fn packets_round_trip() {
        for p in [
            Packet::Request("load-conn".into(), readme_msg()),
            Packet::Response(Message::new().kv("success", "yes")),
            Packet::UnknownCommand,
            Packet::Register("ike-updown".into()),
            Packet::Unregister("ike-updown".into()),
            Packet::Confirm,
            Packet::UnknownEvent,
            Packet::Event("child-updown".into(), readme_msg()),
        ] {
            let frame = p.encode().unwrap();
            let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
            assert_eq!(len, frame.len() - 4);
            assert_eq!(Packet::decode(&frame[4..]).unwrap(), p);
        }
    }

    #[test]
    fn malformed_input_refused() {
        let deep: Vec<u8> = std::iter::repeat_n([SECTION_START, 1, b'a'], MAX_DEPTH + 1)
            .flatten()
            .collect();
        let cases: &[&[u8]] = &[
            &[3, 4, b'k'],             // truncated name
            &[3, 1, b'k', 0, 9, b'v'], // truncated value
            &[1, 1, b's'],             // section never closed
            &[2],                      // end without start
            &[4, 1, b'l', 3],          // key-value inside a list
            &[9],                      // unknown element
            &deep,
        ];
        for case in cases {
            assert!(Message::decode(case).is_err(), "{case:?}");
        }
        assert!(Packet::decode(&[CMD_UNKNOWN, 3]).is_err(), "trailing bytes");
        assert!(Packet::decode(&[42]).is_err(), "packet type");
    }

    #[test]
    fn oversize_refused() {
        let mut out = Vec::new();
        let long = "k".repeat(256);
        assert!(matches!(
            Message::new().kv(&long, "v").encode(&mut out),
            Err(ViciError::TooLarge)
        ));
        let big = vec![b'v'; 70_000];
        assert!(matches!(
            Message::new().kv("k", &big).encode(&mut out),
            Err(ViciError::TooLarge)
        ));
    }

    #[test]
    fn debug_prints_no_value() {
        let m = Message::new()
            .kv("data", "hunter2")
            .list("owners", ["alice"]);
        let s = format!("{m:?}");
        assert!(!s.contains("hunter2") && !s.contains("alice"), "{s}");
        assert!(s.contains("data") && s.contains("7 bytes"), "{s}");
    }

    #[tokio::test]
    async fn client_matches_answers_in_order_and_routes_events() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let (client, mut events) = Client::from_stream(ours);
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let p = read_packet(&mut theirs).await.unwrap().unwrap();
                seen.push(p.clone());
                let answer = match p {
                    Packet::Register(_) => Packet::Confirm,
                    Packet::Request(name, _) if name == "nope" => Packet::UnknownCommand,
                    Packet::Request(..) => {
                        // An event streams before the response.
                        let ev = Packet::Event("log".into(), Message::new().kv("msg", "hi"));
                        theirs.write_all(&ev.encode().unwrap()).await.unwrap();
                        Packet::Response(Message::new().kv("success", "no").kv("errmsg", "bad"))
                    }
                    _ => unreachable!(),
                };
                theirs.write_all(&answer.encode().unwrap()).await.unwrap();
            }
            seen
        });
        client.register("log").await.unwrap();
        let e = client.call("load-conn", Message::new()).await.unwrap_err();
        assert!(
            matches!(e, ViciError::Failed(ref m) if m == "load-conn: bad"),
            "{e}"
        );
        assert!(matches!(
            client.request("nope", Message::new()).await,
            Err(ViciError::UnknownCommand(_))
        ));
        let (name, msg) = events.recv().await.unwrap();
        assert_eq!((name.as_str(), msg.str("msg")), ("log", Some("hi")));
        assert_eq!(server.await.unwrap().len(), 3);
        // Peer gone: events end, requests fail.
        assert!(events.recv().await.is_none());
        assert!(client.request("x", Message::new()).await.is_err());
    }
}
