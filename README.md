# nftui

**English** · [Magyar](README.hu.md) · [Español](README.es.md) · [Português (BR)](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Italiano](README.it.md)

[![CI](https://img.shields.io/github/actions/workflow/status/aafeher/nftui/ci.yml?branch=main&label=CI)](https://github.com/aafeher/nftui/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/aafeher/nftui/codeql.yml?branch=main&label=CodeQL)](https://github.com/aafeher/nftui/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/aafeher/nftui/graph/badge.svg)](https://codecov.io/gh/aafeher/nftui)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/aafeher/nftui/badge)](https://scorecard.dev/viewer/?uri=github.com/aafeher/nftui)
[![Latest release](https://img.shields.io/github/v/release/aafeher/nftui)](https://github.com/aafeher/nftui/releases/latest)
[![License: MIT](https://img.shields.io/github/license/aafeher/nftui)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/aafeher/nftui)](go.mod)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-blue)](#requirements)
[![Downloads](https://img.shields.io/github/downloads/aafeher/nftui/total)](https://github.com/aafeher/nftui/releases)

![nftui demo](assets/demo.gif)

`nftui` is a Terminal User Interface for managing `nftables` on Linux. Browse
the live ruleset, edit rules with full structured editors for every condition
and action type, and apply changes back to the kernel — without ever touching
the `nft` CLI directly.

Built in Go with the [Bubble Tea](https://github.com/charmbracelet/bubbletea)
framework. Talks to the kernel over netlink via the
[`google/nftables`](https://github.com/google/nftables) library.

## Features

### Ruleset browsing & management

- Tree view of all tables and chains with live data fetched from the kernel.
  The skeleton (tables, chains, sets, named objects) renders immediately on
  startup; per-chain rule counts fill in asynchronously, so a ruleset with
  many chains stays interactive while the rule lists arrive in the
  background (each chain row briefly shows `[loading rules...]` until its
  fetch lands).
- Per-chain rule listing with human-readable rendering of every parsed
  expression. The list is windowed — only the rules that fit on screen are
  serialized and drawn, so a chain with 1000+ rules costs the same to scroll
  as one with 10. The inline filter (`/`) caches each rule's lowercase
  haystack the first time it's matched, so subsequent keystrokes stay
  responsive on large chains.
- Per-rule detail view organised into tabs by condition category.
- Full CRUD on tables, chains and rules: create, rename / edit properties,
  delete (with confirmation), reorder rules up / down within a chain, insert
  before / append at end.

### Rule editor — supported conditions

| Category | Matches |
|----------|---------|
| **CT (conntrack)** | state, direction, status, mark, secmark, expiration, helper, l3proto, protocol, proto-src, proto-dst, labels, eventmask, ip saddr / daddr, bytes, packets, avgpkt (with direction), zone, count |
| **IPv4 header** | saddr, daddr (CIDR), protocol, ttl, length, dscp, version, hdrlength, id, frag-off, checksum |
| **IPv6 header** | saddr, daddr (CIDR), length, nexthdr, hoplimit, version, dscp (6-bit), flowlabel (20-bit) |
| **TCP** | sport, dport, sequence, ackseq, flags (MultiSelect), window, checksum, urgptr, doff |
| **UDP / UDPLITE** | sport, dport, length (UDP) / csumcov (UDP-Lite checksum coverage — the same wire cell, renamed from the `meta l4proto` context; `udplite length` does not exist), checksum |
| **SCTP** | sport, dport, vtag, checksum, **chunk** (RFC 4960 chunk-type match: data / init / init-ack / sack / heartbeat / heartbeat-ack / abort / shutdown / shutdown-ack / error / cookie-echo / cookie-ack / ecne / cwr / shutdown-complete / auth / asconf-ack / i-data / forward-tsn / asconf / i-forward-tsn — bare presence and per-type sub-field constraints both supported: chunk-type Select drives a sub-field Select (`tsn` / `stream` / `ssn` / `ppid` for DATA; `init-tag` / `a-rwnd` / `os` / `mis` / `init-tsn` for INIT; `cum-tsn-ack` / `a-rwnd` / `num-gap-ack-blocks` / `num-dup-tsns` for SACK; etc.) plus a value input that BE-encodes into the matching 1 / 2 / 4 byte width) |
| **Meta (interface)** | iifname, oifname, iif, oif, iiftype, oiftype, iifgroup, oifgroup |
| **Meta (proto / socket / packet)** | length, protocol (EtherType), nfproto, l4proto, mark, priority, skuid, skgid, cgroup, rtclassid, pkttype, cpu |

### Rule editor — supported actions

- **Verdicts**: `accept`, `drop`, `return`, `jump <chain>`, `goto <chain>` —
  with chain name input for jump / goto targets.
- **Reject**: `with icmp type`, `with icmpx type`, `with tcp reset` — family-
  aware (the ICMP type Select changes for ip / ip6 / inet / bridge tables).
- **Log**: prefix, level (emerg…debug), NFLOG group, snaplen, queue-threshold —
  with pre-save validation against kernel-rejected combinations (e.g. `level`
  forbidden in NFLOG mode).
- **Counter**: edit packet and byte counts on an anonymous counter (typical use
  is reset to 0).
- **Limit**: rate, unit (second/minute/hour/day/week), burst, type
  (packets/bytes), over.

### Editor UX

- Each tab groups related fields; **Tab** / **Shift+Tab** moves the focus
  between sub-inputs.
- Modified fields are highlighted; cleared inputs remove the underlying match.
- **F2** validates and applies all changes through netlink (`NLM_F_REPLACE`).
- A footer help line always lists every available key binding in the current
  view.

## Requirements

- **Linux** with a kernel that has `nftables` support.
- **Go 1.26+** to build from source.
- **`CAP_NET_ADMIN`** at runtime (run via `sudo` or grant the capability with
  `setcap`).
- A terminal at least **80x24** characters. Below that nftui shows a resize
  prompt instead of a cramped layout.

The runtime does **not** require the `nft` CLI for the core read / edit /
write path — communication is direct over netlink. The `nft` binary is only
used by a few targeted operations where round-tripping through the CLI is
safer than reconstructing kernel state (table rename, base-chain
recreation).

## Installation

```bash
git clone https://github.com/aafeher/nftui.git
cd nftui
go build -o nftui .
```

### Prebuilt packages

Each [release](https://github.com/aafeher/nftui/releases) attaches native
packages for `amd64` and `arm64`, all built from the same binary as the
archives and listed in `checksums.txt` (so the cosign signature covers them):

| Format | Distros | Install |
|--------|---------|---------|
| `.deb` | Debian / Ubuntu | `sudo apt install ./nftui_<ver>_linux_amd64.deb` |
| `.rpm` | Fedora / RHEL / openSUSE | `sudo dnf install ./nftui_<ver>_linux_amd64.rpm` |
| `.apk` | Alpine | `sudo apk add --allow-untrusted ./nftui_<ver>_linux_amd64.apk` |
| `.pkg.tar.zst` | Arch | `sudo pacman -U ./nftui_<ver>_linux_amd64.pkg.tar.zst` |
| `.ipk` | OpenWrt (opkg) | `opkg install ./nftui_<ver>_linux_amd64.ipk` |

Every package installs `nftui` to `/usr/bin`, the man page to
`/usr/share/man/man1`, and declares the `nftables` runtime dependency. The
binaries are static (CGO-free), so they run on glibc and musl systems alike.
OpenWrt is migrating from `opkg` to `apk`, so on matching architectures the
`.apk` should serve newer apk-based OpenWrt while the `.ipk` covers the existing
opkg releases. Routers on other architectures (mips, armv7) are out of scope —
build from source there.

**Arch / AUR:** the release `.pkg.tar.zst` installs directly with `pacman -U`,
no AUR needed. nftui does not publish to the AUR itself; a community maintainer
is welcome to adopt the reference [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD)
(a `-bin` package over the release tarball).

**Gentoo:** the repo is a standard Go module, so `go build -o nftui .` is the
simplest path. Two community-maintainable reference ebuilds are provided for a
local overlay: [`nftui-1.2.2.ebuild`](packaging/gentoo/nftui-1.2.2.ebuild)
builds from source via `go-module.eclass`, and
[`nftui-bin-1.2.2.ebuild`](packaging/gentoo/nftui-bin-1.2.2.ebuild) installs the
prebuilt release binary; install one or the other (they share `/usr/bin/nftui`
and block each other). See
[`packaging/gentoo/README.md`](packaging/gentoo/README.md) for overlay setup.
nftui does not maintain a Portage / GURU entry.

### Nix flake

The repository ships a [`flake.nix`](flake.nix) with a `buildGoModule` package
for `x86_64-linux` and `aarch64-linux`, a `devShell` that mirrors the CI
toolchain, and a runnable `apps.default`:

```bash
nix build              # builds into ./result/bin/nftui (+ man page)
nix run                # builds and runs (needs CAP_NET_ADMIN at runtime)
nix develop            # toolchain: go, gopls, goreleaser, nftables, mandoc
```

`flake.nix` carries a pinned `vendorHash` for the Go dependencies, and it has
to be re-pinned whenever `go.sum` changes — including on every Dependabot
`gomod` pull request, which updates `go.mod` / `go.sum` but cannot touch the
flake. The build then fails with `hash mismatch … got: sha256-…`; paste that
printed value into the `vendorHash` line. This keeps binary releases
(Goreleaser) and Nix builds independent: the Nix path does not block release
publishing.

### Docker

A [`Dockerfile`](Dockerfile) builds a small (~17 MB) image that bundles the
`nft(8)` CLI nftui needs at runtime:

```bash
docker build -t nftui:local .
# versioned build (sets `nftui --version`):
docker build -t nftui:1.2.2 --build-arg VERSION=1.2.2 .
```

nftui manages the **host** ruleset, so the container needs the host network
namespace, the `NET_ADMIN` capability, and an interactive TTY:

```bash
docker run --rm -it --network host --cap-add NET_ADMIN nftui:local
```

Flags pass straight through, e.g. `… nftui:local --read-only`.

A [`docker-compose.yml`](docker-compose.yml) wires the same options up. Use
`run` (not `up`) so the TUI gets a real TTY:

```bash
docker compose run --rm nftui
```

The container runs as root and relies on `--cap-add NET_ADMIN` plus the
container boundary for isolation; with `--network host` it edits the host's
nftables — the same privilege footprint as running the binary on the host (see
[Privilege model & deployment hardening](#privilege-model--deployment-hardening)).

### Running

Either with `sudo`:

```bash
sudo ./nftui
```

…or grant the binary the required capability once:

```bash
sudo setcap cap_net_admin=ep ./nftui
./nftui
```

### Installing the man page (optional)

```bash
sudo install -m 0644 man/nftui.1 /usr/share/man/man1/               # English
sudo install -m 0644 man/hu/nftui.1 /usr/share/man/hu/man1/         # Hungarian (optional)
sudo install -m 0644 man/es/nftui.1 /usr/share/man/es/man1/         # Spanish (optional)
sudo install -m 0644 man/pt_BR/nftui.1 /usr/share/man/pt_BR/man1/   # Brazilian Portuguese (optional)
sudo install -m 0644 man/fr/nftui.1 /usr/share/man/fr/man1/         # French (optional)
sudo install -m 0644 man/de/nftui.1 /usr/share/man/de/man1/         # German (optional)
sudo install -m 0644 man/it/nftui.1 /usr/share/man/it/man1/         # Italian (optional)
sudo mandb        # if your system uses man-db (Debian / Ubuntu / Fedora …)
man nftui         # then it's available everywhere
```

A locale-aware `man` picks the translated page from `$LANG` / `$LC_MESSAGES`
(e.g. `LANG=hu_HU.UTF-8 man nftui`). Preview from the source tree without
installing:

```bash
man -l man/nftui.1          # English
man -l man/hu/nftui.1       # Hungarian
man -l man/es/nftui.1       # Spanish
man -l man/pt_BR/nftui.1    # Brazilian Portuguese
man -l man/fr/nftui.1       # French
man -l man/de/nftui.1       # German
man -l man/it/nftui.1       # Italian
```

## Command-line flags

| Flag | Description |
|------|-------------|
| `--table <name>` | Restrict the tree to a single table — its chains, sets, and named objects. The match is by name across every family, so `--table filter` will include both `inet filter` and `ip filter` if both exist. Unknown names exit before the TUI starts with the list of available tables. |
| `--config <file>` | Apply the given nftables ruleset via `nft -f <file>` **before** the TUI starts. **This mutates the running ruleset** — the file may contain `flush ruleset`. Use to bring up a known state for testing. Resolved before `--table` so the post-load kernel state is what `--table` validates against. |
| `--read-only` | Disable every write path: no rule add / insert / move / delete / edit / save, no chain / table / set create / delete, no counter reset. Blocked keys dim out of the footer (per the footer-completeness invariant) and a `[READ-ONLY MODE]` marker rides next to the title in every main view. Useful for safe browsing, auditing, or pairing with `--config` to inspect a fixture without risk of accidental edits. |
| `--lang <code>` | Set the interface language, e.g. `en`, `hu`, `es`, `pt-BR`, `fr`, `de` or `it`. Overrides the locale environment (`LC_ALL` / `LC_MESSAGES` / `LANG`). An unset or unsupported value falls back to locale auto-detection, and finally to English. Only languages nftui ships a catalog for are honoured — currently **English**, **Hungarian**, **Spanish**, **Brazilian Portuguese**, **French**, **German** and **Italian**. See [Language / localization](#language--localization). |
| `--help` (also `-h`) | Print the full flag list with one-line descriptions and usage examples, then exit. Goes to stdout (so you can pipe to `less`); explicit `--help` exits 0. Invalid flags emit the same usage to stderr and exit 2. |
| `--version` | Print `nftui <version>` to stdout and exit 0. The version is injected at release-build time; a binary built from source reports the Go build-info module version, or `dev` for a plain `go build`. |

Examples:

```bash
sudo ./nftui --table filter                              # show only table(s) named 'filter'
sudo ./nftui --table missing                             # exits: "table 'missing' not found. Available tables: …"
sudo ./nftui --config examples/example-nftables-01.conf  # load the manual-test fixture, then browse it
sudo ./nftui --read-only                                 # safe browsing — every write key is dimmed and inert
sudo ./nftui --config new.conf --table filter            # apply new.conf, then restrict the view to its 'filter' table
./nftui --version                                        # print the version and exit (no privileges needed)
```

Without `--config`, the running ruleset is left untouched. Without `--table`, every table is shown. Without `--read-only`, every CRUD action is available.

## Language / localization

nftui's interface is localized. The language is resolved once at startup, in this order:

1. the `--lang <code>` flag (e.g. `--lang hu`);
2. otherwise the POSIX locale environment — `LC_ALL`, then `LC_MESSAGES`, then `LANG` (the `.codeset` / `@modifier` suffixes are ignored, and `C` / `POSIX` mean English);
3. otherwise English.

An unset or unsupported code falls back to auto-detection and finally to English, so nftui always starts in a language it has a catalog for. The choice is fixed for the session — there is no in-app language switch.

**Supported languages:** English (source), Hungarian (`hu`), Spanish (`es`), Brazilian Portuguese (`pt-BR`), French (`fr`), German (`de`) and Italian (`it`). English is the *source* locale: every user-facing string in the TUI resolves through the embedded message catalogs (`i18n/locales/*.json`), with English as the fallback for any missing key.

**Scope:** the interactive TUI — the tree, dashboards, the rule / chain / set views, the create / edit dialogs, the rule editor, footers, and confirmations — is fully localized. nftables' own vocabulary (attribute names like `type` / `hook` / `policy`, verdicts, expression keywords, and any copy-pasteable rule syntax) stays in English in every language, so what you read still matches what `nft` accepts. The `--help` / `--version` output is English-only — it is consumed outside the TUI, and `--help` is resolved before the language is selected. The `nftui(1)` man page ships in English ([`man/nftui.1`](man/nftui.1)), Hungarian ([`man/hu/nftui.1`](man/hu/nftui.1)), Spanish ([`man/es/nftui.1`](man/es/nftui.1)), Brazilian Portuguese ([`man/pt_BR/nftui.1`](man/pt_BR/nftui.1)), French ([`man/fr/nftui.1`](man/fr/nftui.1)), German ([`man/de/nftui.1`](man/de/nftui.1)) and Italian ([`man/it/nftui.1`](man/it/nftui.1)), and this README has [Hungarian](README.hu.md), [Spanish](README.es.md), [Brazilian Portuguese](README.pt-BR.md), [French](README.fr.md), [German](README.de.md) and [Italian](README.it.md) translations.

```bash
sudo ./nftui --lang hu             # Hungarian interface
sudo ./nftui --lang es             # Spanish interface
sudo ./nftui --lang pt-BR          # Brazilian Portuguese interface
sudo ./nftui --lang fr             # French interface
sudo ./nftui --lang de             # German interface
sudo ./nftui --lang it             # Italian interface
LANG=hu_HU.UTF-8 sudo -E ./nftui   # Hungarian via the locale environment
sudo ./nftui --lang en             # force English regardless of locale
```

## Privilege model & deployment hardening

nftui reads and writes the kernel's nftables ruleset over netlink, which needs
the **`CAP_NET_ADMIN`** capability. It has **no authentication or authorization
of its own**: any user who can launch nftui with that capability can rewrite the
firewall. nftui is therefore only as safe as the way you grant that privilege —
grant it too broadly and the binary becomes a *confused deputy*. Enforce access
at the OS layer. Two patterns are recommended.

### Recommended: `sudo` with a restricted rule

Run nftui through `sudo` and limit who may do so. Create a dedicated group
(e.g. `nftadm`), add the trusted operators, and add a rule with `visudo`:

```sudoers
# /etc/sudoers.d/nftui  (edit with: visudo -f /etc/sudoers.d/nftui)
# Let the nftadm group run nftui as root — and nothing else.
%nftadm ALL=(root) /usr/local/bin/nftui
```

- Use the **absolute path** so a different `nftui` earlier on `PATH` can't be
  substituted.
- Keep password prompts on (no `NOPASSWD`) for interactive use: `sudo` writes an
  auth-log entry for every invocation, giving you a who-and-when record.
- Operators then run `sudo nftui`. nftui reads `SUDO_USER`, so with the
  [audit log](#audit-logging) enabled, every applied change records the human
  behind `sudo`, not just `root`.

For a read-only/browse role, grant a wider group the `--read-only` form only.
`sudo` matches the command **and** its arguments exactly, so this rule permits
`sudo nftui --read-only` but not the unrestricted `sudo nftui`:

```sudoers
%nftview ALL=(root) /usr/local/bin/nftui --read-only
```

### Alternative: a group-restricted `setcap` binary

If you must run without `sudo` (e.g. automation), grant the capability to the
file but restrict **who can execute it** — never leave it world-executable:

```bash
sudo chown root:nftadm /usr/local/bin/nftui
sudo chmod 750         /usr/local/bin/nftui   # root: rwx, nftadm: r-x, others: none
sudo setcap cap_net_admin+ep /usr/local/bin/nftui
```

- The capability rides with the **file**, not the user, so `chmod 755` + `setcap`
  effectively hands firewall-rewrite power to every local account. `chmod 750`
  with a dedicated group is what keeps it contained.
- A `setcap` binary bypasses `sudo`, so there is **no sudo auth-log entry** and
  `SUDO_USER` is empty — rely on `NFTUI_AUDIT_LOG` for the change record (it
  still captures the real UID/user).
- Keep the binary and its parent directories writable only by `root` so the
  capability-bearing file can't be swapped.

### Defense in depth

- Turn on the [audit log](#audit-logging) (`NFTUI_AUDIT_LOG`) so every mutation
  is attributed and timestamped — the OS controls *who can run* nftui; the audit
  log records *what they changed*.
- Use `--read-only` for inspection/audit roles that should never mutate state.
- `sudo` integrates with **PAM**, so re-authentication, MFA, or time/host
  restrictions (`pam_time`, `pam_access`) are configured at the PAM layer — this
  is the "PAM wrapping" for nftui; the tool deliberately adds no access control
  of its own.

## Audit logging

For change-management and compliance (e.g. SOC 2 / PCI-DSS), nftui can record
every ruleset mutation it applies. Set the `NFTUI_AUDIT_LOG` environment
variable to a writable file path:

```bash
sudo NFTUI_AUDIT_LOG=/var/log/nftui-audit.log ./nftui
```

When the variable is **unset or empty, auditing is off** and nftui behaves
exactly as before — there is no file I/O on the mutation path. When set, every
applied change (create / delete / rename table, chain and set; add / insert /
move / delete / edit rule; add / delete set element; delete / reset named
object; `--config` load; ruleset flush) appends one JSON object per line:

```json
{"time":"2026-06-19T10:30:00.12Z","uid":0,"user":"root","sudo_user":"alice","op":"delete-rule","target":"ipv4 filter input handle 7","result":"ok"}
```

Each record carries the UTC timestamp, the effective UID and user, the human
operator behind `sudo` (`sudo_user`, from `SUDO_USER`), the operation, the
target object, and the outcome (`result` is `ok` or `error`, with an `error`
field on failure — rejected attempts are logged too). Properties:

- **Append-only** — nftui only ever appends; it never rotates, truncates, or
  reads the file back. Rotate it with `logrotate` or ship the lines to a SIEM.
- **0600** — the file is created owner-read/write only.
- **Fail-open** — if the path cannot be opened nftui prints one warning and
  continues without auditing; a broken audit path never blocks firewall
  management. Ensure the path is writable by the nftui process.

## Key bindings

### Main tree view (tables + chains)

| Key | Action |
|-----|--------|
| `↑` / `k` | move selection up |
| `↓` / `j` | move selection down |
| `Enter` / `→` / `←` | expand / collapse |
| `F3` | open chain (rule list) |
| `n` | new table |
| `c` | new chain |
| `e` | edit selected table or chain |
| `d` | delete selected table or chain |
| `/` | search |
| `r` | refresh from kernel |
| `q` / `Esc` / `Ctrl+C` | quit |

### Chain view (rule list)

| Key | Action |
|-----|--------|
| `↑` / `k` | move selection up |
| `↓` / `j` | move selection down |
| `F3` | view rule |
| `F4` | edit rule |
| `a` | append rule at end |
| `i` | insert rule before selected |
| `K` (Shift+k) | move selected rule up |
| `J` (Shift+j) | move selected rule down |
| `d` | delete rule |
| `/` | filter rules by substring (verdict, condition keyword, comment) |
| `Esc` | back |
| `q` | quit |

While the filter is active, `↑` / `↓` navigate the filtered list, `Enter` /
`F3` open the selected rule for viewing, `F4` opens the editor, and `Esc`
clears the filter.

### Rule editor

| Key | Action |
|-----|--------|
| `F5` / `F6` | previous / next tab |
| `Tab` / `Shift+Tab` | next / previous field |
| `F2` | save (validate + apply to kernel) |
| `Esc` / `F3` | back |
| `q` / `Ctrl+C` | quit |

## Example ruleset

`examples/example-nftables-01.conf` is the canonical manual-test fixture. It
covers every feature documented above and is verified with `nft -c -f` against
the host kernel. For a realistic, good-practice starting point rather than a
feature showcase, `examples/example-host-firewall.conf` is a hardened
single-host firewall (default-deny inbound except SSH/HTTP/HTTPS, unrestricted
outbound, forwarding denied). Load either explicitly only on a system where
overwriting the nftables state is OK:

```bash
sudo nft -c -f examples/example-nftables-01.conf       # syntax check
sudo nft flush ruleset                                 # reset (DANGER on prod)
sudo nft -f examples/example-nftables-01.conf          # apply
```

> `nftui` itself does **not** mutate the running ruleset on startup — it only
> reads the current kernel state and writes changes the user explicitly makes.

## Project layout

```
main.go                        program entry point
nft/                           kernel-talking core
  rule.go                      expression → Rule structure parser
  nft_linux.go                 netlink CRUD operations (Linux build tag)
  nft_stub.go                  no-op stubs for non-Linux builds
  expr/                        per-expression format helpers
  nftserializer/               ruleset → human-readable output
ui/                            Bubble Tea TUI
  main_window.go               top-level model (tree view)
  chain_view.go                rule list
  rule_view.go                 rule detail (read-only)
  rule_edit.go                 rule editor with tabbed FieldEditors
  field_*.go                   one file per FieldEditor
i18n/                          i18n / localization (embedded message catalogs)
  i18n.go                      language detection / matching + the T() translator
  locales/                     per-language JSON catalogs (en, hu, es, pt-BR, fr, de, it)
examples/example-nftables-01.conf  manual-test fixture
man/nftui.1                    man page (groff/mandoc; see "Installation")
CHANGELOG.md                   per-version release notes (Keep a Changelog format)
```

## Testing

```bash
go test ./...                            # unit tests (no kernel required)
sudo nft -c -f examples/example-nftables-01.conf   # validate the fixture
```

### Integration tests

Tests under the `integration` build tag exercise the live netlink read **and**
write paths with the same helpers the TUI uses: applying a ruleset via `nft -f`
and reading it back, plus creating / renaming / deleting tables and chains and
adding / inserting / moving / deleting rules, asserting the kernel state read
back after each step. They're excluded from the default `go test ./...` and
skip themselves when not running as root, so a plain `go test` stays portable.

```bash
sudo -E go test -tags=integration ./nft/ -v
```

Each test creates a uniquely-named table (timestamp-suffixed, so concurrent
runs and leftover state don't collide) and tears it down in `t.Cleanup`, even
when assertions fail. The `nft` binary must be on PATH; install it from the
`nftables` package on your distro if missing.

### Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the same checks
on every push and pull request to `main` / `develop`:

- **Build & unit tests** — `gofmt -l`, `go vet ./...` (default and `integration`
  build tags), `go build ./...`, and `go test -race ./...`.
- **Integration tests** — installs the `nftables` package, then runs
  `sudo -E go test -tags=integration -v ./nft/` so the harness has the
  `CAP_NET_ADMIN` it needs to apply a live ruleset. Writes a coverage
  profile over the `nft` tree (`-coverpkg=./nft/...`) and prints the total
  in the job log — the live netlink path is invisible to the unit-test
  profile, so this is where its coverage is observable. Runs only after the
  unit-test job is green.
- **Vulnerability scan** — runs `govulncheck ./...` against the module and the
  Go standard library. As its own check (parallel to the build), it fails the
  run only when a known vulnerability is reachable from nftui's call graph.
- **Reproducible build check** — builds the release binaries twice with
  `goreleaser build --snapshot` and fails if the two differ, verifying the
  `mod_timestamp` / `-trimpath` / CGO-free build is byte-for-byte reproducible.
- **Nix flake build** — on a Nix runner, `nix flake check` + `nix build .#default`
  build [`flake.nix`](flake.nix) end-to-end (compiling nftui and running its unit
  suite in the sandbox), so the flake can't silently break. This lane also
  guards the pinned `vendorHash` against `go.sum` drift: a dependency bump
  fails it with `hash mismatch … got: sha256-…` until that value is pinned in
  `flake.nix`.

Dependency and GitHub-Actions updates are automated with Dependabot
(`.github/dependabot.yml`, weekly), which opens PRs as upstream releases and
security fixes land. `github.com/google/nftables` is excluded from those PRs
because it is intentionally held at a pinned snapshot. Two sets are grouped
into a single PR each: every `github/codeql-action*` step (CodeQL aborts when
its sub-actions run different releases) and every Go module (each batch needs
one matching `vendorHash` re-pin).

The Go toolchain comes from `go.mod` via `actions/setup-go` with
`go-version-file: go.mod`: the `toolchain` line (currently `go1.27.5`) picks
the exact version CI and the release build use, while the `go` line stays the
minimum for building from source. Without a `toolchain` line setup-go would
install exactly the `go` line's version — the oldest supported release, not a
patched one. Bumping either line updates CI in the same commit. Concurrent runs
on the same ref cancel earlier in-flight runs (`cancel-in-progress: true`).

## Release process

Releases are driven by [Goreleaser](https://goreleaser.com/) and a tag-trigger
workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml)):

1. Promote the `[Unreleased]` section in `CHANGELOG.md` to `[X.Y.Z] - <date>`.
2. `git tag vX.Y.Z` and `git push --tags`.
3. The Release workflow extracts the matching `[X.Y.Z]` section from
   `CHANGELOG.md`, then runs Goreleaser, which builds reproducible Linux
   `amd64` / `arm64` binaries (`CGO_ENABLED=0 -trimpath -ldflags='-s -w'`,
   `mod_timestamp` pinned to the commit time), bundles each with `LICENSE`,
   `README.md`, `CHANGELOG.md`, and `man/nftui.1` into a `tar.gz`, also emits
   `.deb` / `.rpm` / `.apk` / Arch `.pkg.tar.zst` / OpenWrt `.ipk` packages
   (nfpm, same binary), writes a SHA-256 `checksums.txt` covering every
   artifact, and publishes the GitHub Release with the curated notes as the
   body.
4. The release is hardened with supply-chain attestation: `checksums.txt` is
   signed with **cosign** (keyless — the signature is bound to the workflow's
   OIDC identity via Fulcio/Rekor, no stored private key), a **Syft SBOM** is
   emitted per archive, and a **SLSA build-provenance** attestation is recorded
   for the archives, checksums, and the dependency tarball below.
5. A reproducible `nftui-<X.Y.Z>-deps.tar.xz` (the Go module cache, from
   `scripts/gen-deps-tarball.sh`) is uploaded for offline source builds — chiefly
   the Gentoo source ebuild, whose `go-module.eclass` forbids network access at
   build time. Its contents are pinned by `go.sum`, so it rides on the
   build-provenance attestation rather than `checksums.txt` (already signed).

Verifying a downloaded release:

```bash
# 1. signature over the checksum file (keyless cosign). Pin the signer to this
#    repo's release workflow AND GitHub's OIDC issuer — a wildcard identity/issuer
#    ('.*') only proves the signature is internally valid, not that *we* produced
#    it, so it would accept a signature from any Fulcio identity and defeat the
#    purpose of keyless verification.
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github\.com/aafeher/nftui/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
# 2. the archive against the trusted checksums
sha256sum --check --ignore-missing checksums.txt
# 3. build provenance (binds the bytes to this repo's release workflow)
gh attestation verify nftui_<ver>_linux_amd64.tar.gz --repo <owner>/nftui
```

To validate the config locally without publishing:

```bash
goreleaser check                                                  # config syntax only
goreleaser release --snapshot --clean --skip=publish,sign,sbom    # build into dist/
```

`sign` / `sbom` are skipped locally because they need the CI runner's `cosign`
OIDC identity and `syft`; the provenance attestation is workflow-only. Snapshot
output (`dist/`) is gitignored, so the working tree stays clean.

## Release history

Per-version release notes live in [CHANGELOG.md](CHANGELOG.md) in
[Keep a Changelog](https://keepachangelog.com/) format. Major milestones
to date:

- **v0.1.0** (2026-05-24) — first publishable release: full CT / meta / IP / port
  matches, every verdict action, full ruleset CRUD.
- **v0.2.0** (2026-05-24) — NAT statements (`snat`, `dnat`, `masquerade`), `queue`, `quota`.
- **v0.3.0** (2026-05-24) — extended protocol matches (ICMP / ICMPv6, SCTP, DCCP,
  AH, ESP, COMP, Ethernet, VLAN, ARP, IPv6 extension headers).
- **v0.4.0** (2026-05-24) — sets, maps and named objects.
- **v0.5.0** (2026-05-25) — sets / maps / named objects polish & hardening
  (interval-set delete fix, dynset flag, CIDR support, verdict maps).
- **v0.6.0** (2026-05-29) — feedback-channel consistency and transient-hint
  UX: auto-fading tree hints, unified Reset / Delete error routing.
- **v0.7.0** (2026-05-29) — error messaging (`CAP_NET_ADMIN` advice, rejected-rule
  display) and navigation (`/` search in the tree, `/` filter in `chainView`).
- **v0.8.0** (2026-05-30) — CLI flags (`--table`, `--config`, `--read-only`,
  `--help`), release polish (CHANGELOG, man page), `sctp chunk` editor, async
  incremental loading.
- **v0.9.0** (2026-06-19) — release infrastructure (integration test harness, CI
  workflow, virtualized rule list, Goreleaser release pipeline, Nix flake
  packaging) plus an enterprise-readiness hardening pass: supply-chain
  attestation (cosign / SBOM / SLSA provenance), CI vulnerability scanning, an
  optional mutation audit log, defense-in-depth identifier validation, and
  governance & deployment docs (`SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`).
- **v1.0.0** (2026-06-20) — first stable release: broadened install paths
  (Debian / RPM, Alpine / Arch / OpenWrt packages, a Docker image, community
  Gentoo / AUR references), proven reproducibility and Nix-flake CI lanes, the
  `--version` flag, a Go-module dependency tarball for offline source builds, and
  IPv6 source / destination address rendering.
- **v1.1.0** (2026-06-21) — terminal-fit & navigation UX plus a security/CI
  hardening wave: an 80x24 minimum with frame clamping and a resize prompt,
  alternate-screen rendering, scroll-to-focus in the rule editor and scrolling
  in the rule view, a compact chain header; fixes for quit flushing the ruleset
  and rules rendering twice; OpenSSF Scorecard / CodeQL / Codecov, Go fuzz
  targets, and SHA-pinned actions.

- **v1.2.0** (2026-07-18) — internationalization & localization: the whole
  TUI is localized — the English source plus Hungarian, Spanish, Brazilian
  Portuguese, French, German and Italian — via embedded, parity-tested message
  catalogs with `--lang` / POSIX-locale selection, localized confirm mnemonics
  (the German `j` alias is language-gated to protect vim-scroll muscle
  memory), and a full man page + README translation pair for every language.

- **v1.2.1** (2026-11-22) — payload field naming fixes & dependency refresh:
  transport-header matches are named from one shared table, so the chain list,
  the rule view and the `.nft` export agree, and the export no longer writes
  rules `nft` rejects; UDP-Lite's checksum coverage shows as `udplite csumcov`.
  Plus man-page flag-drift tests, an animated demo in every README, refreshed
  Go dependencies (Go 1.26+ to build from source), and release binaries built
  with Go 1.27.4.

- **v1.2.2** (2026-12-12) — Go 1.27.5 security update: binaries rebuilt with
  Go 1.27.5 for GO-2026-7038 (`encoding/json`), plus patch updates of the
  Charm TUI libraries and `golang.org/x/sys` and an Alpine 3.25 base for the
  Docker image; no functional changes.

## License

MIT — see [LICENSE](LICENSE).
