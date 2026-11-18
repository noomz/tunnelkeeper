//! Framing bounds (§C.api Bounds): oversize refused before buffering.
#![forbid(unsafe_code)]

use tokio::io::{AsyncWriteExt, BufReader, duplex};
use tunnelkeeper_api::codec::{FrameError, read_frame, write_msg};

#[tokio::test]
async fn codec_frame_bounds() {
    let (mut tx, rx) = duplex(64);
    let mut rx = BufReader::with_capacity(8, rx);
    let writer = tokio::spawn(async move {
        tx.write_all(b"{\"a\":").await.expect("write");
        tx.write_all(b"1}\n12345678\n").await.expect("write");
        tx.write_all(b"123456789").await.expect("write");
        tx.write_all(&[b'x'; 1000]).await.expect("write");
    });
    let mut partial = Vec::new();
    // Split across writes and reader buffers.
    let f = read_frame(&mut rx, 8, &mut partial).await.expect("frame");
    assert_eq!(f.as_deref(), Some(&b"{\"a\":1}"[..]));
    // Exactly at the bound is fine.
    let f = read_frame(&mut rx, 8, &mut partial).await.expect("frame");
    assert_eq!(f.as_deref(), Some(&b"12345678"[..]));
    // One past the bound is refused while still unterminated, holding <= max.
    let err = read_frame(&mut rx, 8, &mut partial)
        .await
        .expect_err("too large");
    assert!(matches!(err, FrameError::TooLarge { max: 8 }), "{err}");
    assert!(partial.len() <= 8);
    drop(rx);
    let _ = writer.await;
}

#[tokio::test]
async fn codec_eof_and_truncation() {
    let (mut tx, rx) = duplex(64);
    let mut rx = BufReader::new(rx);
    tx.write_all(b"half").await.expect("write");
    drop(tx);
    let mut partial = Vec::new();
    let err = read_frame(&mut rx, 64, &mut partial)
        .await
        .expect_err("truncated");
    assert!(matches!(err, FrameError::Truncated));

    let (tx, rx) = duplex(64);
    drop(tx);
    let mut rx = BufReader::new(rx);
    let mut partial = Vec::new();
    assert!(
        read_frame(&mut rx, 64, &mut partial)
            .await
            .expect("eof")
            .is_none()
    );
}

#[tokio::test]
async fn codec_write_refuses_oversize() {
    let mut out = Vec::new();
    let err = write_msg(&mut out, &"x".repeat(20), 8)
        .await
        .expect_err("too large");
    assert!(matches!(err, FrameError::TooLarge { max: 8 }));
    assert!(out.is_empty(), "nothing written");
    write_msg(&mut out, &"x", 8).await.expect("fits");
    assert_eq!(out, b"\"x\"\n");
}
