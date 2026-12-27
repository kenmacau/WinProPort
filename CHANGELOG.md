# Changelog

## 1.1.0 (2026-12-27)

Changes since 1.0.0.

### Added

- English interface. Switch between System, 中文 and English in Settings; no restart needed.
- **Incoming**: shows which devices are connected to your listening TCP ports, where they are (same LAN, internet, VPN/shared address) and for how long.
- **Away summary**: after the PC was locked, or the main window was not shown, for at least 10 minutes, a banner lists new ports and any periods with no records.
- **Port lookup shortcut**: a global shortcut opens a small window that shows who is using a port. Off by default.
- **Watch list**: get notified when a chosen port or program opens, closes or changes hands. A service restart is not reported as closed.
- **Smooth drawing**: the main window is drawn by the graphics card, on by default, with a switch in Settings. On the one PC tested, late frames fell from 85.0% in 1.0.0 to 2.5% when resizing the window and from 95.2% to 0.1% when scrolling the table; moving the window showed no clear difference. It uses more memory: private memory with the main window open averaged 215 to 417 MB, instead of 113 to 154 MB with software drawing, and part of it stays in use after you close the window to the tray. The README has the details.
- `build.ps1 -Output <folder>` publishes to another folder.
- License, third-party notices and security policy.

### Changed

- New program icon. In the tray it is red while a flagged port that you have not trusted is open, yellow while a new port marked Review is waiting for you, and blue otherwise. New low-risk ports no longer change the color. The icon turns yellow or red at once and calms down after 5 quiet seconds. The tooltip shows how many new ports need review.
- Tray updates no longer run on the interface thread. The radar pauses while the window is being dragged. The mini monitor redraws only when its content changes.
- .NET profile-guided recompilation is turned off to reduce memory use.
- Release builds no longer contain debug information, so they carry no paths from the build PC. Crash logs therefore have no line numbers.

### Fixed

- Scroll bars are easier to grab, on every page: the whole width works, right up to the edge, and the handle no longer shrinks to a few pixels in long lists such as the timeline.
- The tray icon is added again automatically if Windows did not accept it the first time.
- `build.ps1` no longer lets the .NET SDK add an entry to your user PATH or create an HTTPS development certificate on its first run.

### Compatibility

- Existing 1.0.0 data files keep working and are not translated or rewritten.
- The smooth drawing setting is on when an older settings file has no value for it. 1.0.0 ignores it.
- If you go back to 1.0.0, the port lookup shortcut is reset to off.

## 1.0.0

First release. Chinese interface only.
