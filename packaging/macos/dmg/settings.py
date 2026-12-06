# dmgbuild settings: the Tunnelkeeper dmg window (T47, §C.gui Design). packaging/macos/build.sh runs
#   dmgbuild -s settings.py -D app=<Tunnelkeeper.app> -D background=<background.tiff> Tunnelkeeper <out.dmg>
# Layout matches background.svg: app at (160, 180), Applications at (480, 180), 640x400 window.
import os.path

app = defines["app"]  # noqa: F821 (dmgbuild provides defines)
background = defines["background"]  # noqa: F821

format = "UDZO"
files = [app]
symlinks = {"Applications": "/Applications"}
icon_locations = {os.path.basename(app): (160, 180), "Applications": (480, 180)}

window_rect = ((200, 200), (640, 400))
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
show_icon_preview = False
arrange_by = None
icon_size = 128
text_size = 13
