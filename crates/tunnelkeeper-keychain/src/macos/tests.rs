use std::path::Path;

use super::sibling;

#[test]
fn sibling_pairs_cli_and_gui() {
    let m = Path::new("/Applications/Tunnelkeeper.app/Contents/MacOS");
    assert_eq!(
        sibling(&m.join("tunnelkeeper")),
        Some(m.join("tunnelkeeper-gui"))
    );
    assert_eq!(
        sibling(&m.join("tunnelkeeper-gui")),
        Some(m.join("tunnelkeeper"))
    );
    assert_eq!(sibling(Path::new("/x/keychain_smoke-1234")), None);
}
