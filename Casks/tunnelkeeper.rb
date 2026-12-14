# Homebrew cask (SPEC §C.pkg, T34). Tap: brew tap noomz/tunnelkeeper https://github.com/noomz/tunnelkeeper
# version + sha256 are stamped from the released dmg by packaging/macos/cask.sh.
cask "tunnelkeeper" do
  version "0.1.2"
  sha256 "647ba9c1f1430216531d1404b7a7c99ab2b64bc748f69f14c5e49b553a285f3d"

  url "https://github.com/noomz/tunnelkeeper/releases/download/v#{version}/Tunnelkeeper-#{version}-arm64.dmg"
  name "Tunnelkeeper"
  desc "VPN agent for OpenVPN, GlobalProtect, FortiGate SSL VPN and IPsec"
  homepage "https://github.com/noomz/tunnelkeeper"

  # Engine bundles are tagged engines-<hash> as pre-releases; only product releases count.
  livecheck do
    url :url
    strategy :github_latest
  end

  # Sparkle updates the app in place (Settings › Updates); brew upgrade skips it unless --greedy.
  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :tahoe

  app "Tunnelkeeper.app"
  binary "#{appdir}/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper"

  # Upgrades run this too (Homebrew skips only signal on upgrade). Homebrew then reopens the GUI it quit,
  # which registers the new Daemon from /Applications (§C.gui). Install steps run sandboxed, where
  # LaunchServices is unreachable (B32), so the cask cannot start the GUI itself: see caveats.
  # Unregisters the Daemon; it tears every Tunnel down as it stops (routes + DNS reverted) and the
  # script waits for that. Keeps Profiles, keychain items and the tunnelkeeper group.
  uninstall quit:   "space.noomz.tunnelkeeper",
            script: {
              executable: "#{appdir}/Tunnelkeeper.app/Contents/MacOS/tunnelkeeper",
              args:       ["uninstall"],
            }

  # /usr/local/bin/tunnelkeeper: the GUI's "Install command-line tool…" link (§C.gui); not under
  # uninstall, which upgrades run too.
  # Keychain items (service space.noomz.tunnelkeeper.<profile>) are never removed automatically.
  zap script: {
        executable: "/usr/sbin/dseditgroup",
        args:       ["-o", "delete", "tunnelkeeper"],
        sudo:       true,
      },
      delete: [
        "/Library/Application Support/tunnelkeeper",
        "/Library/Logs/tunnelkeeper",
        "/usr/local/bin/tunnelkeeper",
      ],
      trash:  [
        "~/Library/Application Support/space.noomz.tunnelkeeper",
        "~/Library/Caches/space.noomz.tunnelkeeper",
        "~/Library/HTTPStorages/space.noomz.tunnelkeeper",
        "~/Library/Preferences/space.noomz.tunnelkeeper.plist",
        "~/Library/WebKit/space.noomz.tunnelkeeper",
      ]

  caveats <<~EOS
    Open Tunnelkeeper.app once after installing, and after an upgrade if it was not running:
    it registers the tunnelkeeper Daemon (first time: approve it in System Settings → General →
    Login Items & Extensions).
  EOS
end
