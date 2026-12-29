# Overwatch (Nexon KR) on Linux — fixing Blizzard error `0xE01300B0`

Since Overwatch's Korean service moved to **Nexon** on 2026-08-12, the game fails to
launch under **Proton/Wine on Linux** with Blizzard error **`0xE01300B0`**.
This repository contains a working fix and a full root-cause analysis.

[한국어](README.md) · **English**

## Symptoms

- Launching Overwatch from Battle.net → a black window appears briefly, then closes
- Two error dialogs follow, in this order (the underlying exception is `0xC06D007E`)
- Reinstalling, Scan and Repair, switching Proton builds, clearing shader caches —
  **all have no effect**
- The game worked in the same setup right up until the Nexon transfer

**Dialog 1** — titled `Overwatch`

```
Overwatch has encountered a critical error during startup.
Please reinstall the game and try again.
```

**Dialog 2** — titled `Overwatch`, quoted from the Korean client:

```
설치한 파일에 문제가 있습니다. 문제가 지속되면 게임을 다시 설치해 주십시오.
(0xE01300B0)

블리자드와 이 문제에 대해 논의할 때 아래의 신고 ID를 사용하십시오.
```

Translated: *"There is a problem with the installed files. Please reinstall the game
if the problem persists. (0xE01300B0) — Use the report ID below when discussing this
issue with Blizzard."* The exact English-client wording may differ; the code is what
matters.

If the code in parentheses is not `0xE01300B0`, the cause may be a different one.

If your symptoms differ (you can log in but matchmaking fails, graphics glitches,
etc.), this is not your problem.

## Requirements

```bash
sudo apt install bubblewrap openssl python3     # Ubuntu / Debian
sudo dnf install bubblewrap openssl python3     # Fedora
sudo pacman -S bubblewrap openssl python        # Arch
sudo zypper install bubblewrap openssl python3  # openSUSE
```

`bubblewrap` (`bwrap`) usually ships with Steam already.

## Step 1 — install

```bash
git clone https://github.com/seolcu/overwatch-nexon-linux-fix.git
cd overwatch-nexon-linux-fix
chmod +x overwatch-nexon-linux-fix.sh
./overwatch-nexon-linux-fix.sh install
```

`install` does two things:

1. **Locates the Overwatch Wine prefix.** It searches the usual places for Steam
   (non-Steam shortcuts), Lutris, Bottles, Heroic and plain wine, looking for the
   prefix that contains `gamescale64.dll`.
2. **Installs the cross-signed certificate into the prefix and builds a trust list.**
   The prefix registry is backed up to `system.reg.bak-overwatch-nexon-fix` first; if
   the backup fails, `install` stops without changing it.
   The trust list is built under `~/.local/share/overwatch-nexon-fix/certs`; the
   system trust store is never touched.

On success it prints the prefix it found along with launcher-specific instructions.

### If the prefix is not found

If your prefix lives outside your home directory (an external drive, say) or in an
unusual place, point at it directly.

```bash
# find it first
find ~ / -name gamescale64.dll 2>/dev/null

# walk up from that path; the prefix is the directory containing system.reg
OW_PREFIX=/path/to/prefix ./overwatch-nexon-linux-fix.sh install
```

If several prefixes are found, the script lists them and stops so you can pick one
with `OW_PREFIX`.

## Step 2 — add the launch wrapper to your launcher

Installing the certificate is not enough on its own. **The game has to be launched
through the wrapper every time**, because the trust list swap only applies to the
launched process — which is exactly what keeps your system untouched.

On every launch the wrapper also removes the self-signed certificate if the game put it
back into the prefix. With `OW_PREFIX` it checks only that prefix. Without it, it checks
every prefix you ran `install` on, plus the one the launcher passes in
`STEAM_COMPAT_DATA_PATH` or `WINEPREFIX`. Earlier versions recorded only the last prefix,
so if you installed on several, run `install` once more on each. It warns about a prefix
that is recorded as installed but has no cross-signed certificate (for example, after the
launcher recreated it). It does not change the registry of a prefix you never ran `install`
on; it prints a warning and runs the command anyway. The fix does not work in that case,
so run `install` first. It also warns and runs the command if no prefix can be selected or
the certificate cannot be removed. If a Wine session is already running, the prefix is not
checked and the warning is only about that session.

The wrapper command is the same for every launcher:

```
/full/path/overwatch-nexon-linux-fix.sh run <original launch command>
```

Get the full path from the `install` output or from
`./overwatch-nexon-linux-fix.sh status`. If the path contains spaces, quote it (the
printed commands already are; in Heroic's wrapper field enter the path without quotes). Find your launcher below.

### Steam, as a non-Steam game ✅ verified

Right-click the Battle.net shortcut → **Properties** → **Launch Options**:

```
/full/path/overwatch-nexon-linux-fix.sh run %command%
```

Do not omit `%command%`.

### Lutris

Right-click the game → **Configure** → **System options** → **Command prefix**:

```
/full/path/overwatch-nexon-linux-fix.sh run
```

Stop after `run` — Lutris appends the actual command itself. (If you don't see
System options, enable the **Advanced** toggle at the bottom right.)

This works with umu-launcher (`umu-run`) too — the wrapper goes on the outside and the
umu/pressure-vessel container is created inside it. Just make sure **Battle.net is not
already running** when you hit play: if launching is handed to an existing instance,
the game comes up outside the wrapper while Lutris's log still looks correct.

### Heroic Games Launcher

Game **Settings** → **Advanced** → **Wrapper command**:

```
/full/path/overwatch-nexon-linux-fix.sh run
```

### Bottles

Bottles has no wrapper command field, so launch from a terminal:

```bash
/full/path/overwatch-nexon-linux-fix.sh run \
  bottles-cli run -b "BottleName" -p "Battle.net"

# Flatpak build
/full/path/overwatch-nexon-linux-fix.sh run \
  flatpak run --command=bottles-cli com.usebottles.bottles run -b "BottleName" -p "Battle.net"
```

Wrap that in a `.desktop` file or a shell alias if you don't want to type it each
time. If you'd rather not use a terminal at all, see the **alternative** below.

### Plain wine

Just prefix whatever you normally run:

```bash
/full/path/overwatch-nexon-linux-fix.sh run \
  env WINEPREFIX=~/.wine wine "C:\\Program Files (x86)\\Battle.net\\Battle.net Launcher.exe"
```

### Alternative — when you can't use a wrapper

If you only use Bottles through its GUI, or a Flatpak sandbox blocks nested `bwrap`,
you can remove the self-signed certificate from the system trust store instead.

> ⚠️ **Two caveats**
> - **This affects the whole system.** It changes TLS validation for browsers and
>   everything else. Most servers send the cross-certificate along with their chain,
>   so in practice things keep working — but this is riskier than the wrapper.
> - **It does nothing for Steam.** The Steam runtime container uses certificates from
>   its own runtime image, not from the host. Steam users must use the wrapper.

```bash
# export the certificate to remove
./overwatch-nexon-linux-fix.sh export-root ./g4.pem

# Fedora / RHEL family
sudo cp ./g4.pem /etc/pki/ca-trust/source/blacklist/
sudo update-ca-trust

# Debian / Ubuntu family — prefix the line with '!'
sudo sed -i 's|^mozilla/DigiCert_Trusted_Root_G4.crt|!&|' /etc/ca-certificates.conf
sudo update-ca-certificates
```

**Step 1 is still required** either way — the cross-signed certificate has to be in
the prefix.

To undo: delete the file from the blacklist directory (Fedora) or remove the `!`
(Debian), then re-run `update-ca-trust` / `update-ca-certificates`.

## Verify

```bash
./overwatch-nexon-linux-fix.sh status
```

```
프리픽스 / prefix        : /home/user/.local/share/Steam/steamapps/compatdata/…/pfx
교차서명 인증서 / cert   : 설치됨 installed ✓
신뢰 목록 / trust list   : 정상 ok ✓ (292 files)
```

Three checkmarks plus the wrapper in your launcher means you're ready to play.

If something goes wrong, use **`doctor`** instead of `status`. It doesn't just check
that files exist — it verifies the trust list, the wrapper's mount namespace and the
prefix registry for real.

```bash
./overwatch-nexon-linux-fix.sh doctor
```

```
1. 호스트 신뢰 목록 / host trust list
  ✓ self-signed G4 excluded
  ✓ pinned root present
  ✓ cross-certificate verifies up to the pinned root
2. 래퍼 네임스페이스 / inside the wrapper
  ✓ self-signed G4 hidden inside
3. Wine 프리픽스 / Wine prefix
  ✓ cross-certificate stored and valid
  ✓ self-signed G4 absent from the prefix Root store
4. 실행 중인 세션 / running sessions
  ✓ nothing running outside the wrapper
```

`doctor` exits with status `1` if any check shows ✗, and `0` otherwise. `!` warnings
do not count as failures.

Section **5. environment** is meant to be pasted straight into a bug report.

## Troubleshooting

**`install` stops with "wineserver is running"**
Close the game, Battle.net, your launcher and Steam. If something is still holding
on, run `pkill -x wineserver` and try again.

**"Self-signed DigiCert Trusted Root G4 not present in the system bundle"**
Your distribution already excludes that certificate. In that case no trust list swap
is needed — do step 1 only and try launching without the wrapper.

**Wrapper is set but `0xE01300B0` persists**

Run `./overwatch-nexon-linux-fix.sh doctor` first — whatever comes back ✗ is your
cause. If everything is ✓ and it still fails, work through these in order.

- **Make sure Battle.net isn't already running.** A session started outside the
  wrapper never gets the fix. If your launcher hands "play" to an existing Battle.net
  instance, the game comes up over there — while the launcher's own log still shows
  the wrapper as the parent process, so this is easy to miss. Close everything first:
  ```bash
  pkill -f Battle.net; pkill -x wineserver
  ```
- On Steam, make sure `%command%` is in the launch options.
- On Flatpak Steam/Bottles/Heroic, nested `bwrap` may be blocked by the sandbox —
  `doctor` reports **2. 래퍼 네임스페이스** as ✗. Use the native package, or the
  **alternative** above.
- The trust list rebuilds automatically when the system CA bundle changes; to force
  it, `rm -rf ~/.local/share/overwatch-nexon-fix/certs` and run `install` again.
- If none of that helps, **the cause may simply be a different one.** `0xE01300B0` is
  a catch-all Blizzard code for "something is wrong with your installation"; this
  script addresses one specific path to it. Confirm the inner exception really is
  `0xC06D007E`:
  ```bash
  # prepend to the Steam launch options, then
  PROTON_LOG="+timestamp,+pid,+tid,+seh,+chain,+crypt,+wintrust" %command%
  grep -n 'c06d007e' ~/steam-*.log
  ```
  No `c06d007e` means this isn't the bug you have. Please open an issue with the
  `doctor` output.

**Grepping `system.reg` still finds the self-signed G4 thumbprint**
That's expected. The two hits under `Software\Wine\HostImportedCertificates` and its
32-bit view (`Wow6432Node`) are Wine's own bookkeeping, not a trust store. Only the
`SystemCertificates\Root\Certificates\...` entry matters, and `doctor` checks that one
for you. See §6 of [`docs/ANALYSIS.md`](docs/ANALYSIS.md) (Korean).

**Different symptoms (login fails, no matchmaking, …)**
Not this bug. This script only addresses `0xE01300B0`, where the game never starts.

## Uninstall

```bash
./overwatch-nexon-linux-fix.sh uninstall
```

Reverts only the certificate entries the script changed in the prefix registry (using
the backup as the reference) and removes the trust list. The rest of the registry,
including everything written since `install`, is left as it is. If the backup also contains
the cross-certificate, it may predate the install, so it is kept and you are told.

If you ran `install` on several prefixes, one `uninstall` reverts every recorded one.
With `OW_PREFIX`, only that prefix is reverted. If any are left, they are listed and
the trust list and records are kept; if a prefix could not be reverted because it is
missing or inaccessible, the exit status is `1`. Older versions recorded only the last
prefix, so earlier ones are just reported when auto-detection finds them; revert those
with the printed command. Prefixes outside the searched locations are not reported, so
pass them with `OW_PREFIX` yourself.

Even if the backup file is empty or damaged (an earlier version could leave one when the
disk was full), `uninstall` removes the cross-signed certificate. It exits with status `1` only when
the original state cannot be restored: the certificate is there but the self-signed one is
gone (`install` warns about this too). Put a good copy of the backup in place of that
file if you have one, then run `uninstall` again; without one, that just clears the record.
While the original state can still be determined, `install` and `run` make a new backup and
keep the damaged file as `system.reg.bak-overwatch-nexon-fix.damaged` (with `.1`, `.2` … added
if that name is taken), or tell you if they cannot. A backup cut off where a value happens to
be complete, even in the middle of a line, looks like an intact one, so it cannot be reported;
a cut inside the self-signed certificate entry is still detected.

If you moved or deleted a prefix, the record of the old path remains and `uninstall`
keeps failing. Revert a moved prefix with `OW_PREFIX=/new/path ... uninstall`, then drop
the old record:

```bash
./overwatch-nexon-linux-fix.sh forget /old/prefix/path
```

`forget` removes only that record; it does not revert the prefix. If the prefix is just
temporarily inaccessible, such as on an external drive, reconnect it and run `uninstall`
instead. Dropping the last record also removes the trust list.

If the install record (`~/.local/share/overwatch-nexon-fix/prefixes`) is unreadable, empty
or cut off, `install`, `uninstall` and `forget` change nothing and exit with status `1`.
Follow the printed steps: fix the permissions, or move the damaged record aside and run
`OW_PREFIX=/path ... uninstall` (or `install` to keep using it) for every prefix you
installed to. `run` is not blocked by this.

`install`, `uninstall` and `forget` run one at a time. If another one is running, they wait
for it, and after two minutes they exit with status `1` without changing anything. `run`
never waits. On filesystems without lock support you only get a warning, so do not run them
at the same time there.

**Remember to remove the wrapper from your launcher's settings too.**

## What the script actually does

`Overwatch.exe` verifies the Authenticode signature of `gamescale64.dll` and **pins
the SHA-1 of the certificate chain's root certificate**. Under Wine the chain ends one
certificate short, so the pin comparison fails.

```
Windows :  NEXON → G4 Code Signing CA1 → G4 (cross-signed) → DigiCert Assured ID Root CA  ✓
Wine    :  NEXON → G4 Code Signing CA1 → G4 (self-signed) ■ stops here                    ✗
```

The script makes Wine build the same chain Windows does: it adds the public
cross-signed certificate to the prefix and hides the self-signed root from the game's
trust list.

**It does not disable the signature check — it lets it pass, correctly.** The DLL is
genuinely signed by NEXON Korea Corporation and is verified as such. No game files are
patched, no anti-cheat is touched, and the host trust store is not modified.

📄 **Full root-cause analysis in [`docs/ANALYSIS.md`](docs/ANALYSIS.md)** — including
the disassembly of the delay-load helper, the certificate chain comparison, every dead
end that was tried, and the upstream Wine issues.

## Verified environment

| | |
|---|---|
| Distro | Fedora 44, kernel 7.1.8, KDE Plasma (Wayland) |
| GPU | AMD Radeon RX 7700 XT, Mesa 26.1.6 (RADV) |
| Proton | GE-Proton11-5 / Proton Experimental 11.0, Steam Linux Runtime (steamrt4) |
| Setup | Battle.net launcher added to Steam as a non-Steam game |
| Result | launches → logs in → **playable through matchmaking** |

The Lutris, Heroic, Bottles and plain-wine instructions are **untested**. The
mechanism is identical so they should work, but the exact name of each launcher's
setting varies by version. Reports either way are welcome — open an issue and I'll
fold them into the docs.

## Upstream

This is a workaround. The real fix belongs in Wine's `crypt32`:

- `CertGetCertificateChain` does not consider alternative chains through
  cross-certificates; it terminates at the first trusted self-signed root it finds,
  whereas Windows builds every candidate chain and scores them.
- `CertCreateCertificateChainEngine` does not implement `hExclusiveRoot` or
  `hRestrictedRoot` (both return `E_INVALIDARG`).

Once that is fixed upstream, this script becomes unnecessary.

## More

A summary with the verified environment, plus other Linux and self-hosting fixes, is at [blog.seolcu.com](https://blog.seolcu.com/projects/overwatch-nexon-linux-fix/).
If this helped you, a ⭐ star or [GitHub Sponsors](https://github.com/sponsors/seolcu) support is appreciated.

## License

[MIT](LICENSE).

The DigiCert cross-signed certificate embedded in the script is a public CA
certificate distributed by DigiCert and is not covered by the MIT license.
See [NOTICE](NOTICE).

<sub>
Keywords: Overwatch Linux fix, Overwatch Nexon Korea Proton, Overwatch 0xE01300B0,
0xC06D007E, Overwatch won't launch Proton, Battle.net Proton, Steam Deck Overwatch,
gamescale64.dll, Wine certificate chain, DigiCert Trusted Root G4.
Error text: "Overwatch has encountered a critical error during startup. Please
reinstall the game and try again.",
"설치한 파일에 문제가 있습니다. 문제가 지속되면 게임을 다시 설치해 주십시오.",
"블리자드와 이 문제에 대해 논의할 때 아래의 신고 ID를 사용하십시오."
</sub>
