//! V33: keychain items are written only after the Gateway accepts; a
//! rejected saved item is marked stale, not deleted; `one_time` values are
//! never saved. L0 against the in-memory Store.
#![forbid(unsafe_code)]

use tunnelkeeper_api::wire::{
    AnswerValues, FailReason, PromptField, PromptId, PromptInfo, PromptKind, TunnelId,
};
use tunnelkeeper_keychain::{Listed, MemStore, Store, Vault, listed};
use zeroize::Zeroizing;

const P: &str = "work";

fn field(name: &str, secret: bool, one_time: bool) -> PromptField {
    PromptField {
        name: name.into(),
        label: None,
        secret,
        one_time,
        blob: false,
    }
}

fn prompt(n: u64, kind: PromptKind, fields: Vec<PromptField>) -> PromptInfo {
    PromptInfo {
        id: PromptId::new(1, n),
        tunnel: TunnelId::new(1, 1),
        kind,
        fields,
        login_url: None,
        saml_server: None,
        gp_stage: None,
        expires_in_s: 120,
        requested_by: Some(1),
    }
}

fn creds(n: u64) -> PromptInfo {
    prompt(
        n,
        PromptKind::Xauth,
        vec![
            field("username", false, false),
            field("password", true, false),
        ],
    )
}

fn psk(n: u64) -> PromptInfo {
    prompt(n, PromptKind::Psk, vec![field("psk", true, false)])
}

fn otp(n: u64) -> PromptInfo {
    prompt(n, PromptKind::Otp, vec![field("otp", true, true)])
}

fn vals(pairs: &[(&str, &str)]) -> AnswerValues {
    AnswerValues(
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

fn vault(store: &MemStore) -> Vault {
    Vault::new(P, Some(Box::new(store.clone())))
}

/// The user types every asked field; returns what was sent.
fn type_in(v: &mut Vault, p: &PromptInfo, typed: &[(&str, &str)]) -> AnswerValues {
    let fill = v.fill(p);
    let asked: Vec<_> = fill.ask.iter().map(|f| f.name.as_str()).collect();
    let want: Vec<_> = typed.iter().map(|(k, _)| *k).collect();
    assert_eq!(asked, want, "fields asked");
    let typed = vals(typed);
    let mut sent = fill.values.clone();
    sent.0.extend(typed.0.clone());
    v.answered(fill, &typed);
    sent
}

/// Answers from saved values only; panics if anything had to be asked.
fn silent(v: &mut Vault, p: &PromptInfo) -> AnswerValues {
    let fill = v.fill(p);
    assert!(
        fill.is_silent(),
        "expected a silent answer, asked {:?}",
        fill.ask
    );
    let sent = fill.values.clone();
    v.answered(fill, &AnswerValues::default());
    sent
}

fn items(s: &MemStore) -> Vec<(String, String, bool)> {
    s.items()
        .into_iter()
        .map(|(_, f, v, st)| (f, v, st))
        .collect()
}

fn item(f: &str, v: &str, stale: bool) -> (String, String, bool) {
    (f.into(), v.into(), stale)
}

fn saved(s: &MemStore, pairs: &[(&str, &str)]) {
    for (f, v) in pairs {
        s.put(P, f, v).unwrap();
    }
}

#[test]
fn keychain_save_rules() {
    // Holds typed values across prompts (PSK then XAuth); writes only at up.
    let s = MemStore::default();
    let mut v = vault(&s);
    type_in(&mut v, &psk(1), &[("psk", "k")]);
    type_in(&mut v, &creds(2), &[("username", "u"), ("password", "p")]);
    assert!(s.items().is_empty(), "nothing before up");
    assert_eq!(v.up(), ["password", "psk", "username"]);
    assert_eq!(
        items(&s),
        [
            item("password", "p", false),
            item("psk", "k", false),
            item("username", "u", false)
        ]
    );
}

#[test]
fn one_time_never_saved() {
    let s = MemStore::default();
    let mut v = vault(&s);
    type_in(&mut v, &otp(1), &[("otp", "123456")]);
    let saml = prompt(
        2,
        PromptKind::Saml,
        vec![field("username", false, false), field("cookie", true, true)],
    );
    type_in(&mut v, &saml, &[("username", "u"), ("cookie", "c")]);
    v.up();
    assert_eq!(items(&s), [item("username", "u", false)]);
    // A reusable name flagged one_time is still never saved.
    let mut v = vault(&s);
    let p = prompt(3, PromptKind::Password, vec![field("password", true, true)]);
    type_in(&mut v, &p, &[("password", "once")]);
    v.up();
    assert!(!items(&s).iter().any(|(f, _, _)| f == "password"));
}

#[test]
fn not_saved_without_up() {
    for reason in [
        Some(FailReason::AuthFailed),
        Some(FailReason::AuthNeeded),
        Some(FailReason::EngineCrashed),
        Some(FailReason::ReconnectExhausted),
        None,
    ] {
        let s = MemStore::default();
        let mut v = vault(&s);
        type_in(&mut v, &creds(1), &[("username", "u"), ("password", "p")]);
        v.failed(reason);
        assert!(s.items().is_empty(), "{reason:?}");
        // Nothing held over to a later up.
        assert!(v.up().is_empty());
    }
}

#[test]
fn answered_elsewhere_never_saved() {
    // fill without answered = another Client won the prompt.
    let s = MemStore::default();
    let mut v = vault(&s);
    let _ = v.fill(&creds(1));
    v.up();
    assert!(s.items().is_empty());
}

#[test]
fn silent_answer_when_all_saved_and_fresh() {
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "p")]);
    let mut v = vault(&s);
    assert_eq!(
        silent(&mut v, &creds(1)),
        vals(&[("username", "u"), ("password", "p")])
    );
    let puts = s.puts();
    assert!(v.up().is_empty(), "saved values are not rewritten");
    assert_eq!(s.puts(), puts);
    // one_time field in the prompt: never silent.
    let mut v = vault(&s);
    let p = prompt(
        2,
        PromptKind::Password,
        vec![field("password", true, false), field("otp", true, true)],
    );
    let fill = v.fill(&p);
    assert!(!fill.is_silent());
    assert_eq!(fill.ask.len(), 1);
    assert_eq!(fill.values, vals(&[("password", "p")]));
}

#[test]
fn auth_failed_marks_stale_not_deleted() {
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "bad")]);
    let mut v = vault(&s);
    silent(&mut v, &creds(1));
    v.failed(Some(FailReason::AuthFailed));
    assert_eq!(
        items(&s),
        [item("password", "bad", true), item("username", "u", true)]
    );
    // Next connect asks for the stale fields.
    let mut v = vault(&s);
    let fill = v.fill(&creds(2));
    assert_eq!(fill.ask.len(), 2);
    assert!(fill.values.0.is_empty());
}

#[test]
fn other_failures_do_not_mark_stale() {
    for reason in [
        Some(FailReason::AuthNeeded),
        Some(FailReason::EngineCrashed),
        Some(FailReason::UnsupportedInput),
        Some(FailReason::ReconnectExhausted),
        Some(FailReason::RouteOverlap),
        None,
    ] {
        let s = MemStore::default();
        saved(&s, &[("username", "u"), ("password", "p")]);
        let mut v = vault(&s);
        silent(&mut v, &creds(1));
        v.failed(reason);
        assert!(items(&s).iter().all(|(_, _, st)| !st), "{reason:?}");
    }
}

/// The Daemon turns a re-asked cached secret into `auth_failed` itself, so
/// a prompt the Client sees again is not a rejection (B25): it is answered
/// from saved values again and nothing goes stale.
#[test]
fn reask_reuses_saved_values() {
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "p"), ("psk", "k")]);
    let mut v = vault(&s);
    silent(&mut v, &psk(1));
    silent(&mut v, &creds(2));
    assert_eq!(
        silent(&mut v, &creds(3)),
        vals(&[("username", "u"), ("password", "p")])
    );
    // Password + OTP (mistyped OTP re-asked): password still reused.
    let p = prompt(
        4,
        PromptKind::Password,
        vec![field("password", true, false), field("otp", true, true)],
    );
    type_in(&mut v, &p, &[("otp", "1")]);
    type_in(&mut v, &p, &[("otp", "2")]);
    assert!(v.up().is_empty());
    assert!(items(&s).iter().all(|(_, _, st)| !st));
    // A real rejection still marks every reused value stale.
    let mut v = vault(&s);
    silent(&mut v, &psk(5));
    silent(&mut v, &creds(6));
    v.failed(Some(FailReason::AuthFailed));
    assert!(items(&s).iter().all(|(_, _, st)| *st));
}

#[test]
fn different_shape_is_not_a_reask() {
    // Password then OTP (openconnect 2FA): the OTP prompt says nothing
    // about the saved password.
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "p")]);
    let mut v = vault(&s);
    silent(&mut v, &creds(1));
    type_in(&mut v, &otp(2), &[("otp", "1")]);
    v.up();
    assert!(items(&s).iter().all(|(_, _, st)| !st));
}

#[test]
fn stale_field_asked_fresh_field_filled() {
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "old")]);
    s.mark_stale(P, "password").unwrap();
    let mut v = vault(&s);
    let sent = type_in(&mut v, &creds(1), &[("password", "new")]);
    assert_eq!(sent, vals(&[("username", "u"), ("password", "new")]));
    assert_eq!(v.up(), ["password"]);
    assert_eq!(
        items(&s),
        [item("password", "new", false), item("username", "u", false)]
    );
}

#[test]
fn save_off_writes_nothing() {
    let s = MemStore::default();
    let mut v = vault(&s);
    v.set_save(false);
    type_in(&mut v, &creds(1), &[("username", "u"), ("password", "p")]);
    assert!(v.up().is_empty());
    assert!(s.items().is_empty());
}

#[test]
fn unavailable_store_asks_and_warns_once() {
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "p")]);
    s.set_unavailable(true);
    let mut v = vault(&s);
    type_in(&mut v, &creds(1), &[("username", "u2"), ("password", "p2")]);
    assert_eq!(v.take_warnings().len(), 1);
    assert!(!v.has_store());
    assert!(v.up().is_empty());
    assert!(v.take_warnings().is_empty());
    s.set_unavailable(false);
    assert_eq!(
        items(&s),
        [item("password", "p", false), item("username", "u", false)]
    );
}

#[test]
fn no_store_still_works() {
    let mut v = Vault::new(P, None);
    type_in(&mut v, &creds(1), &[("username", "u"), ("password", "p")]);
    assert!(v.up().is_empty());
}

#[test]
fn offers_answer_then_save_at_up() {
    let s = MemStore::default();
    let mut v = vault(&s);
    v.offer("username", Zeroizing::new("imp".into()));
    v.offer("password", Zeroizing::new("imp-pw".into()));
    v.offer("pkcs12", Zeroizing::new("ignored".into()));
    assert!(s.items().is_empty(), "offers are not saved before up");
    assert_eq!(
        silent(&mut v, &creds(1)),
        vals(&[("username", "imp"), ("password", "imp-pw")])
    );
    assert_eq!(v.up(), ["password", "username"]);
    assert_eq!(
        items(&s),
        [
            item("password", "imp-pw", false),
            item("username", "imp", false)
        ]
    );
}

#[test]
fn rejected_offers_dropped_not_saved() {
    // auth_failed with offers: nothing saved, nothing stale, offers gone.
    let s = MemStore::default();
    let mut v = vault(&s);
    v.offer("password", Zeroizing::new("wrong".into()));
    let p = prompt(
        3,
        PromptKind::Password,
        vec![field("password", true, false)],
    );
    silent(&mut v, &p);
    v.failed(Some(FailReason::AuthFailed));
    assert!(s.items().is_empty());
    assert!(!v.has_offers());
}

#[test]
fn up_starts_a_new_attempt() {
    // After up, a re-auth asking the same shape is judged fresh: it is not
    // a refusal of the connect-time answer.
    let s = MemStore::default();
    saved(&s, &[("username", "u"), ("password", "p")]);
    let mut v = vault(&s);
    silent(&mut v, &creds(1));
    v.up();
    silent(&mut v, &creds(2));
    assert!(items(&s).iter().all(|(_, _, st)| !st));
}

/// I.keychain list (T60): names + stale mark of one Profile, in FIELDS
/// order; the listed type has no value to leak.
#[test]
fn fields_list_names_and_stale_without_values() {
    let s = MemStore::default();
    s.put(P, "password", "pw").unwrap();
    s.put(P, "username", "me").unwrap();
    s.put("other", "psk", "x").unwrap();
    s.mark_stale(P, "password").unwrap();
    let l = |f: &str, stale| Listed {
        field: f.into(),
        stale,
    };
    assert_eq!(
        s.fields(P).unwrap(),
        vec![l("username", false), l("password", true)]
    );
    assert!(s.fields("none").unwrap().is_empty());
    assert_eq!(
        listed([
            ("zz".to_string(), false),
            ("key".into(), false),
            ("psk".into(), false)
        ]),
        vec![l("psk", false), l("key", false), l("zz", false)]
    );
    s.set_unavailable(true);
    assert!(s.fields(P).is_err());
}
