# WinProPort

[中文说明](README.zh-CN.md)

See which program is using each port on your Windows PC, and spot new ones as they open.

![Dashboard: port list, port radar and recent events](docs/images/dashboard.en.png)

*All screenshots use made-up data.*

## Features

- **Live port list.** Program, path, parent process, signature publisher and Windows service name. Search, filter and sort.
- **Risk hints with reasons.** Four levels, from Normal to Flagged. Flagged means "worth checking", not "malware".
- **Notifications** when a new port is worth reviewing, or when the program file behind a known port has been replaced. You can choose to be notified about every new port.
- **Incoming.** Which devices are connected to your listening TCP ports, and for how long.
- **Watch list.** Get notified when a chosen port or program opens, closes or changes hands.
- **Port lookup.** Type a port number to see who is using it. An optional global shortcut (off by default) opens it from any program.
- **Away summary.** What opened while the PC was locked or the window was not shown, for 10 minutes or more.
- **Timeline.** Look back by day or hour, and export to CSV.
- **Actions.** End a process, block or unblock a port in Windows Firewall, trust a program, mark a port as known.
- **Smooth drawing.** Uses the graphics card while the main window is open. See [below](#smooth-drawing).
- **Tray icon.** Red: a flagged port that you have not trusted is open. Yellow: a new port marked Review is open; mark it as known or trust it to clear this. Blue: neither.
- Optional mini monitor, English and Chinese interface.

| Port lookup | Away summary |
| --- | --- |
| ![Port lookup window](docs/images/lookup.en.png) | ![Away summary banner above the dashboard](docs/images/away.en.png) |

## Requirements

- Windows 11, 64-bit (x64)
- [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0), x64

Windows 10 and Arm PCs have not been tested.

## Download and run

1. Install the .NET 10 Desktop Runtime (x64) if you do not have it.
2. Download the zip file from [Releases](../../releases) and unzip it to a folder of your choice.
3. Run `WinProPort.exe`. There is no installer.

Keep the whole folder together. Without the `zh-Hans` folder the program still runs, but only in English.

The [changelog](CHANGELOG.md) lists what is new in each version.

On the first run, all ports that are already open are saved as the baseline. Closing the window keeps WinProPort running in the tray; you are asked the first time. To quit, right-click the tray icon and choose **Quit**.

Options: `--tray` starts in the tray; `--data-dir <folder>` uses another data folder.

### Why SmartScreen may show a warning

The program is not code-signed, so Windows may say "Windows protected your PC" when you run a downloaded copy. To check your download, compare its SHA256 with the one on the release page:

```powershell
Get-FileHash .\WinProPort-<version>-win-x64.zip
```

If they match and you trust this project, choose **More info**, then **Run anyway**. Or build it yourself from source.

### Smooth drawing

The main window is drawn by the graphics card by default. You can turn this off in Settings under **Smooth drawing (uses the graphics card)**; the change takes effect right away.

Measured with the final 1.1.0 program code (only one sentence on the Settings page and documentation changed afterwards) and 1.0.0 in the same test run, on one PC with Intel graphics and a 60 Hz screen, with 500 rows. A late frame took more than 1.5 screen refreshes.

| Late frames | 1.0.0 | 1.1.0, software | 1.1.0, graphics card |
| --- | --- | --- | --- |
| Resizing the window | 85.0% | 81.2% | 2.5% |
| Scrolling the table | 95.2% | 89.7% | 0.1% |
| Moving the window | 0.4% | 0.6% | 0.4% (no clear difference) |

- It uses more memory. In the same test, private memory with the main window open averaged 215 to 417 MB, depending on the action, instead of 113 to 154 MB with software drawing. It was read once after each action. The highest reading was 495 MB instead of 167 MB; short peaks may be higher.
- When you minimize the window or close it to the tray, drawing goes back to software and graphics memory is released, but some private memory stays in use. In an earlier test of a 1.1.0 development build, it was 113 to 135 MB 12 seconds after closing the window (after opening it or switching languages 20 times), and 45 to 47 MB when the window had never been opened.
- In the tray, CPU use was within 5% of 1.0.0 (+0.5%, 95% confidence interval -0.7% to +1.6%), measured without ever opening the main window.
- The mini monitor and the lookup window always use software drawing.
- Without a usable graphics card, in Remote Desktop sessions, or after a graphics error, WinProPort uses software drawing. After an error it restarts itself once to do this. We tested these cases only by simulating them.

## Privacy

- WinProPort makes no network requests: no telemetry, no update check, no upload. It does not open any ports itself.
- Signature checks use only what is already on your PC. Certificate revocation is therefore not checked.
- If a program runs from a network share, reading its file uses that share.

Everything is stored in `%LOCALAPPDATA%\WinProPort`:

| File | Content |
| --- | --- |
| `settings.json` | Settings and trusted programs |
| `known.json` | Baseline and known ports, with program paths |
| `watch.json` | Watch list |
| `away.json` | State for the away summary |
| `history.jsonl` | Port events, up to about 100,000 events or 40 MB |
| `logs\app.log` | Diagnostic log, up to about 1 MB, plus one older copy (`app.log.old`) |

Some files also have a `.bak` copy. A damaged file is kept with `.corrupt` at the end of its name. These files contain program paths and port numbers, so check them before you share them.

## Permissions

WinProPort runs with normal user rights. Windows asks for administrator approval (UAC) only when you:

- end a process that runs with higher rights
- block or unblock a port. This adds or deletes a Windows Firewall rule named `WinProPort_Block_<protocol>_<port>`

Without administrator rights, details of some protected processes cannot be read. They are still listed.

**Start with Windows** is off by default. When on, it writes one value named `WinProPort` to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, for your account only.

### Remove it completely

1. In Settings, turn off **Start with Windows** and unblock everything under **Blocked ports**.
2. Right-click the tray icon and choose **Quit**.
3. Delete the program folder.
4. Delete `%LOCALAPPDATA%\WinProPort`, and your `--data-dir` folder if you used one.

## Build and test from source

You need 64-bit Windows and Git. The build uses .NET SDK **10.0.405**, and `build.ps1` gets it for you.

```powershell
git clone https://github.com/kenmacau/WinProPort.git
cd WinProPort
powershell -ExecutionPolicy Bypass -File build.ps1
```

The script:

1. downloads the SDK from Microsoft (about 290 MB, first run only), checks its SHA512 and unpacks it to `.tools\` in the project. Nothing is installed system-wide.
2. builds and runs the tests, which takes a few minutes. They listen only on `127.0.0.1` and `::1`.
3. publishes the program to `dist\`.

Its messages are in Chinese. Add `-SkipTests` to skip the tests, or `-Output <folder>` to publish elsewhere.

If you already have a [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0), you can use it directly:

```powershell
dotnet build tests\WinProPort.Tests -c Release
dotnet exec tests\WinProPort.Tests\bin\Release\net10.0-windows\WinProPort.Tests.dll
dotnet publish src\WinProPort -c Release -o dist
```

No NuGet packages are used.

| Folder | Content |
| --- | --- |
| `src\WinProPort.Core` | Ports, processes, signatures, risk rules, history, actions |
| `src\WinProPort` | WPF interface, tray, notifications |
| `tests\WinProPort.Tests` | Tests with a small built-in runner |
| `tools` | Development scripts |

## Known limitations

- Ports are scanned once per second by default. Ports open for a shorter time can be missed.
- Whether a connection is incoming is inferred, because Windows does not record it. A few can be missed.
- UDP has no connections, so WinProPort cannot show who is on the other side.
- Connection times count from when WinProPort first saw the connection, not from when it really started.
- If you watch only the new program, a port passing to it from another program is shown as "opened", not as "changed programs".
- The lookup window does not open while a program runs in exclusive full screen.
- If you go back to version 1.0.0, the lookup shortcut is reset to off.
- Nothing is recorded while WinProPort is not running or the PC is asleep.
- A process that hosts several services lists all of them; it cannot tell which one opened the port.
- Firewall blocking covers incoming traffic only.
- Windows "Do not disturb" and notification settings can hide notifications.
- Not tested: several monitors, Remote Desktop, and real sleep and wake-up.

Risk rules and notification rules are described in detail in [docs/details.zh-CN.md](docs/details.zh-CN.md) (Chinese only).

## Security

Please report security problems privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). See also [third-party notices](THIRD-PARTY-NOTICES.md).
