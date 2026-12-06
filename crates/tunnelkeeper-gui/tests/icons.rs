//! T47 (§C.gui Design): the shipped icons are the set `icons/render.sh` makes. Sizes are what the
//! bundlers expect, and the macOS tray icons are template images: black + alpha only, because
//! macOS paints them in the menu bar's own colour; any other colour shows wrong on a dark bar.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

const STATES: [&str; 4] = ["idle", "connecting", "up", "needs_input"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// (width, height, RGBA8 pixels)
fn rgba(rel: &str) -> (u32, u32, Vec<u8>) {
    let bytes = std::fs::read(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let mut d = png::Decoder::new(std::io::Cursor::new(bytes));
    d.set_transformations(
        png::Transformations::normalize_to_color8() | png::Transformations::ALPHA,
    );
    let mut r = d.read_info().unwrap_or_else(|e| panic!("{rel}: {e}"));
    let mut buf = vec![0; r.output_buffer_size().expect("buffer size")];
    let info = r
        .next_frame(&mut buf)
        .unwrap_or_else(|e| panic!("{rel}: {e}"));
    buf.truncate(info.buffer_size());
    let px = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::GrayscaleAlpha => buf
            .chunks(2)
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        other => panic!("{rel}: {other:?}"),
    };
    (info.width, info.height, px)
}

#[test]
fn app_icons_have_their_sizes() {
    for (f, s) in [
        ("icons/16x16.png", 16),
        ("icons/32x32.png", 32),
        ("icons/48x48.png", 48),
        ("icons/64x64.png", 64),
        ("icons/128x128.png", 128),
        ("icons/128x128@2x.png", 256),
        ("icons/icon.png", 512),
        ("ui/app-icon.png", 96),
    ] {
        let (w, h, _) = rgba(f);
        assert_eq!((w, h), (s, s), "{f}");
    }
}

/// Every slot macOS asks for, so no size is scaled from another (16/32 come from the small master).
#[test]
fn icns_has_every_slot() {
    let b = std::fs::read(root().join("icons/icon.icns")).unwrap();
    assert_eq!(&b[..4], b"icns");
    let mut types = Vec::new();
    let mut i = 8;
    while i + 8 <= b.len() {
        let len = u32::from_be_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        types.push(String::from_utf8_lossy(&b[i..i + 4]).into_owned());
        assert!(len >= 8, "bad entry length");
        i += len;
    }
    // ic04/ic05 = 16/32, ic11/ic12 = 16@2x/32@2x, ic07..ic10 = 128..512@2x, ic13/ic14 = 128@2x/256@2x
    for t in [
        "ic04", "ic05", "ic11", "ic12", "ic07", "ic13", "ic08", "ic14", "ic09", "ic10",
    ] {
        assert!(types.iter().any(|x| x == t), "{t} missing: {types:?}");
    }
}

#[test]
fn tray_icons_cover_every_state() {
    for s in STATES {
        for f in [
            format!("icons/tray/{s}.png"),
            format!("icons/tray/{s}_template.png"),
        ] {
            let (w, h, px) = rgba(&f);
            assert_eq!((w, h), (44, 44), "{f}: 22 pt @2x");
            assert!(px.chunks(4).any(|p| p[3] > 0), "{f}: empty");
        }
    }
}

#[test]
fn tray_templates_are_black_and_alpha_only() {
    for s in STATES {
        let f = format!("icons/tray/{s}_template.png");
        let (_, _, px) = rgba(&f);
        for p in px.chunks(4).filter(|p| p[3] > 0) {
            assert_eq!(&p[..3], &[0, 0, 0], "{f}: coloured pixel");
        }
    }
}

/// Each state looks different: no two template images are the same picture.
#[test]
fn tray_states_differ() {
    let all: Vec<_> = STATES
        .iter()
        .map(|s| rgba(&format!("icons/tray/{s}_template.png")).2)
        .collect();
    for i in 0..all.len() {
        for j in i + 1..all.len() {
            assert_ne!(all[i], all[j], "{} = {}", STATES[i], STATES[j]);
        }
    }
}
