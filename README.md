**I disclose that this project is mostly written with the help of Large Lanuage Models, with testing and guidance from my side.**

**Everything in this README up to [Technical Yappery](#technical-yappery) is written by me, not a clanker.**

**Disclaimer: USE AT YOUR OWN RISK. I AM NOT RESPONSIBLE FOR USERS VIOLATING ANY LAWS WITH THIS TOOL.**

# Who's this for?

If you have a stable internet connection where regular services aren't blocked, this project doesn't concern
you.

In my country, Iran, almost every global internet service is either blocked by
the government or restricted by the company because apparently we're all
t\*rrorists!

v2tired is an attempt to make us forget about these restrictions. Just turn on
WiFi/data and use the internet like any sane person. No trying 10 VPNs, no
taking ping tests for hundreds of V2Ray configs, no paying for a VPN service.

# What does it do?

v2tired is a Python tool that can run on Linux, Termux (Android), and Windows.
It provides a local SOCKS proxy that you can connect to and forget about all the
restrictions (most of the time).

# How does it work?

Every 60 minutes (by default), a "refresh" runs:

1. A large collection of V2Ray configs (share links) is gathered from configured
   sources (local files + URLs)

2. A random sample of the configs (e.g. 500 out of thousands) is scanned.

3. Configs are scored on ping, speed (if enabled), and
   credibility (how well it has worked in the near past)

4. The one with the highest score is activated (unless "auto select" is off).

It immediately rechecks the active config, then rechecks it regularly (by
default, every minute). If it stops working, we switch to the next
best-scoring config that still works. If that replacement fails too, we try
the second next best config. If that fails too, we start a new refresh.

If a config fails `max_consecutive_fails` times in a row, it is removed and
"deprived" for about `deprive_timeout_min` minutes (each config gets its own
random timeout, within `deprive_timeout_tolerance` minutes above or below
that). Deprived configs are not re-added from sources when a refresh runs.

By default, LAN addresses and (most) Iranian services bypass the proxy, so you
don't need to turn off your VPN to access your banking app (for example) and
then turn it back on to use YouTube.

# How do I use it?

1. Install Python.

2. Clone this repo and cd to it.

3. `python ./v2tired.py`

4. Access the control panel from your browser. By default, it's exposed on
   [127.0.0.1:7344](http://127.0.0.1:7344/). The default password is, of course,
   `admin`.

5. Browse and manage configs, edit settings and routing rules (direct and
   blocked domains / IPs / geosite files), keep a list of local configs, and
   view logs.

6. Route your device's traffic through v2tired's SOCKS proxy. By default, it's
   exposed on `127.0.0.1:10505`.

> [!WARNING]
> If you want to route your device's traffic through v2tired which is also
> running on your device, make sure v2tired is excluded and **not** routed
> through itself! For example, use direct connections for `python`, `python3`,
> and `xray` (on Windows: `python.exe` and `xray.exe`). On Android, tell your
> VPN to bypass the Termux app.

# What to do when *the company* cuts off the internet nation-wide?

Of course, it's only cut off for the peasants, and higher ups can still enjoy whatever the heck they do on the internet.

1. Don't perform the next steps if they break any laws.

2. Before anything, hit *make all configs local* in the menu, because the source(s) we use to gather configs may stop loading in the first place!

3. Adjust your [settings](#settingstoml-reference) for the situation:
   1. Use higher values for `timeout_sec`, `download_timeout_sec`, and `max_redirects` (e.g. 60, 120, and 100).
   2. A faster refresh interval can also help, because, in my experience, configs start and stop working at random times in these situations (as *the company* performs experiments, I guess). I would set `refresh_interval_min` to 30.
   3. Set `crisis_timeout_min` to 0 to disable crises entirely (crisis mode, outage freeze, and direct `crisis_check_urls` checks during refreshes). We're already in a super crisis!
   4. Crank `max_checks_per_refresh` as high as you can, like 100000.
   5. Set `credibility_window_duration_min` to 10 and `n_credibility_windows` to 144.
   6. Set `max_consecutive_fails` to 48 or higher.
   7. Strip `check_urls` down to a single item, like `https://www.google.com/generate_204`. In a blackout, even a faulty config that only loads a handful of websites is useful.
   8. To reduce chances of waking up big DPI (Deep Packet Inspection, used to detect and block VPN connections), set `max_concurrent_checks` to 1. This will slow down scans to a crawl, but it should make detection less likely.

4. Pray.

# Technical yappery

## Command line arguments

| Argument | Description  |
|-|-|
| `-s FILE`, `--settings FILE` | Use FILE instead of the default `./var/settings.toml`. |
| `-l LEVEL`, `--log-level LEVEL` | Log verbosity, one of `error`, `warn`, `info`, `debug`. Default: `info`. |
| `-L FILE`, `--log-file FILE` | Write logs to FILE. Use `none` to disable file logging. Default: `./var/log.txt` |
| `-m N`, `--log-lines N` | Keep at most N lines in the log file. Default: `2048`. |
| `--update-xray` | Force a (re)download and (re)install of the latest Xray release. |

## Files required next to the script

| File | Description  |
|-|-|
| `v2tired.py` | The entry point and application coordinator. |
| `utils.py` | Constants and helpers. |
| `settings.py` | Settings schema, validation and file handling. |
| `share_links.py` | V2Ray share-link parsing and outbound construction. |
| `proxy.py` | Xray process management and SOCKS/HTTP transport. |
| `index.html` | The control panel page. |

## Runtime files

| File | Description  |
|-|-|
| `var/settings.toml` | Your settings (described below). `--settings FILE` can put this file at a different path. |
| `var/state.toml` | V2Ray configs, scores, credibility-window history, blocked configs, deprived configs and the active config. Managed automatically, saved a few seconds after every change. This path is fixed under `var/`. |
| `var/local-configs.txt` | Your own list of share links, one per line. It is read on every refresh and is always kept under `var/`. |
| `var/log.txt` | The default log file. `--log-file FILE` can put it at a different path, and `--log-file none` disables file logging. |
| `var/geosite-ir.txt`| Optional list of Iranian IP and domain patterns used in the direct routing list in the default settings. |
| `var/geosite-ads.txt`| A geosite matching advertisement and tracking services and porn, used in the block list in the default settings. |
| `xray-bin/` | Downloaded Xray release (`xray` or `xray.exe`). |
| `fonts/` | Control panel fonts. |
| `cacert.pem` | [Windows only] An extra bundle of root certificates. TLS may be finicky on a fresh Windows install until, for example, Windows Update grabs the necessary certificates when it wants. |

## How it works in more details

### Refresh

A refresh runs at startup, when you ask for one in the panel, when no working
config is active, and every `refresh_interval_min` minutes (the timer restarts
when a refresh finishes). It has these phases:

1. **Direct crisis check.** When `crisis_check_urls` is non-empty and
   `check_crisis_urls_during_refresh` is `true`, every refresh first checks
   all entries in `crisis_check_urls` directly, without Xray or the SOCKS proxy.
   If any entry fails, the refresh is canceled before sources or configs are
   changed, and a crisis starts. When the list is empty, the option is off, or
   `crisis_timeout_min` is `0`, this check is skipped.
2. **Read sources.** `local-configs.txt` is always read first, then each entry of
   `sources` in order. Files are read directly. URLs are fetched directly
   first and, if that fails, through the currently active config. A source can
   be plain text or a base64 subscription. Lines and share links that cannot be
   parsed are ignored, the valid ones are kept. New links are added unless they
   are duplicates, blocked, deprived, or rejected by the add filters (see
   [Filtering new configs](#filtering-new-configs)).
3. **Check.** Every config (or a random sample of `max_checks_per_refresh`) is
   checked in parallel (at most `max_concurrent_checks` at a time). A check
   starts a throwaway Xray process that only uses that one config, then
   downloads every entry in `check_urls` through it. The check passes only when
   every response matches its rules (see below). The recorded ping is the
   average response time across those URLs. The panel progress shows the
   completed checks out of the selected sample, followed by the total number
   of configs available before sampling.
4. **Speed test.** The best `top_configs_to_speed_test_after_refresh` configs
   that passed in this refresh download every entry in `speed_test_urls`. Their
   speed is the average of the individual download speeds. A failed speed test
   also fails that config's ping, adds a consecutive failure and marks
   its credibility window failed, exactly like a failed check. The default is
   0, which disables automatic speed tests to save traffic.
5. **Final direct crisis check.** When enabled (see phase 1), all entries in
   `crisis_check_urls` are checked directly again at the end of every refresh
   attempt. If the start check already failed, the refresh was canceled before
   this point, so the crisis URLs are not checked a second time. If this check
   fails, the refresh is canceled and its pre-refresh credibility-window
   histories and consecutive-failure counts are restored. The canceled refresh
   does not prune configs or select a different active config. When the list is
   empty, `check_crisis_urls_during_refresh` is `false`, or `crisis_timeout_min`
   is `0`, this check is skipped.
6. **Finish.** When `max_consecutive_fails` is greater than 0, configs that
   reach that many consecutive failed checks are removed, except the active
   and pinned configs. When `deprive_timeout_min` is greater than 0, each
   removed config is kept in the deprived list and skipped by future source
   imports until its own randomized timeout expires. The list is then sorted,
   and when "auto select" is on, the proxy switches to the best config whose
   latest check passed. Immediately afterwards the active config is rechecked
   and the recheck timer restarts. A recheck that was still running is canceled
   first, so two rechecks never overlap.

A refresh is also a **crisis** when every sampled config fails its checks.
That suggests a connection-wide problem rather than every config failing at
once, so v2tired restores the pre-refresh credibility-window histories and
consecutive-failure counts. Failed pings are kept, but speed-test
results are left unchanged. A crisis never switches the active config.
The credibility-window histories and failure counts stay frozen until a
refresh is not a crisis (including passing the direct crisis checks when they
are enabled). When `crisis_timeout_min` is `0`, an all-failing refresh is not
treated as a crisis: it does not restore histories or failure counts and does
not start an outage freeze.

v2tired also checks whether at least one non-loopback network interface is
operational, without requiring extra permissions. Linux uses `/sys/class/net`;
Android uses the unprivileged `SIOCGIFFLAGS` interface ioctl; Windows uses
`GetAdaptersAddresses` from the IP Helper API.

When a direct crisis check runs and fails, the refresh is canceled, a warning is
logged and a panel toast is shown. The pre-refresh credibility-window
histories and consecutive-failure counts are restored, an outage freeze is
started or preserved, and crisis mode begins. This guard also catches a
connection-wide failure when the operating system still reports an active
network interface.

Separately, when every non-loopback interface is down (for example, airplane
mode is on), the network watcher cancels the refresh immediately and enters
crisis mode. Crisis mode's timeout is paused while all non-loopback
interfaces remain down.

With `crisis_timeout_min = 0`, none of these paths enters crisis mode or starts
an outage freeze. A crisis and an outage freeze that were already active end
immediately.

### Recheck of the active config

Every `recheck_interval_min` minutes, and immediately after every successful
refresh:

- With an active config: it is checked again. If it passes, nothing else
  happens ("still working" is logged). If it fails, the highest-scoring
  other config whose latest check passed is rechecked. If that passes, the
  proxy switches to it. Otherwise the second highest-scoring other working
  config is rechecked; if that passes, the proxy switches to it. When neither
  replacement passes, v2tired logs that no replacement was found and starts a
  refresh.
- Without an active config: the highest-scoring config whose latest check
  passed is checked. If it passes, it becomes active. Otherwise the next best
  one is checked. If neither passes, a refresh starts.
- While a refresh is already running: nothing happens when there is an active
  config whose latest check has not failed, or when "auto select" is off.
  Otherwise the next best working config is checked. If it passes, the proxy
  switches to it; otherwise the second next best one is checked and used when
  it passes. When neither passes, nothing happens, because the refresh is
  already looking for a config.

When a recheck-triggered refresh becomes a crisis, v2tired enters crisis mode
for `crisis_timeout_min` minutes. A refresh canceled because the network is
down also enters crisis mode, even when it was not started by a recheck.
During crisis mode, rechecks check `crisis_check_urls` directly, without Xray
or the SOCKS proxy, unless the list is empty. If every URL passes, crisis mode
ends, a refresh starts unless one is already running, and the active config is
rechecked immediately (even when a refresh was already running). A failed
crisis check leaves crisis mode active until another recheck succeeds or the
timeout expires. When the timeout expires, `crisis_check_urls` is checked
directly before crisis mode ends. If that check fails, the timeout restarts and
v2tired logs "crisis_check_urls failed, continuing crisis mode"; otherwise it
logs "crisis mode timed out". When `crisis_check_urls` is empty, the checks
are skipped and crisis mode ends when its timeout expires. The
credibility-window freeze still lasts until a refresh is not a crisis. The
timeout pauses while the network interfaces are down. When
`crisis_timeout_min` is `0`, crisis mode and the outage freeze are disabled:
a crisis is never entered, an existing one ends immediately, and no
`crisis_check_urls` recheck runs.

Rechecks never overlap. If a recheck should run while one is already running
(for example when a refresh finishes or the periodic interval elapses), the
new recheck is skipped and the running one continues. The immediate recheck
after a refresh restarts the recheck timer, so the next periodic recheck
happens one full interval later.

The regular `refresh_interval_min` timer continues normally during crisis mode.
Both timers (refresh and recheck) use a clock that is not affected by changes
of the system time and keeps counting while the device sleeps (`CLOCK_BOOTTIME`,
or the monotonic clock where it is not available, for example on Windows). This
matters on Android, where the wall clock can jump and a suspended process would
otherwise lose track of how long it has been waiting.

### The proxy

The main, long-running Xray process serves a SOCKS proxy through the active
config. If it dies unexpectedly it is restarted (after three restarts it gives
up and shows an alert). Routing is decided per connection, in this order:

1. Blocked domains and IPs are dropped,
2. Direct domains and IPs bypass the active config,
3. Everything else goes through the active config.

## `settings.toml` reference

The file is validated whenever it is read. Unknown keys and sections are errors,
and the settings editor in the panel refuses to save an invalid file. Changes
saved from the panel apply immediately.

Keys marked "required" must be present. All others have the default shown.

### [general]

| Field | Description  |
|-|-|
| `user_agent` | The `User-Agent` header sent by checks, speed tests and source downloads. Default: a Chrome-on-Windows string (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36`). |
| `verify_tls` (required) | Verify TLS certificates of checks, speed tests and source downloads. Default file: `true`. |
| `timeout_sec` (required) | Connection-initiation time limit in seconds for checks, speed tests and source downloads. For checks, it also remains the overall download limit. Default file: `10.0`. |
| `download_timeout_sec` | Time limit in seconds for the actual response/download stage of speed tests and URL-source downloads, including redirects and the response body. It is separate from `timeout_sec` because downloads can be much larger than connection setup. Default: `60.0`. |
| `max_redirects` (required) | How many HTTP redirects to follow. Default file: `10`. |

### [control_panel]

| Field | Description  |
|-|-|
| `listen_addr` (required) | `"host:port"` of the web panel, IPv6 as `"[::1]:port"`. Default file: `"127.0.0.1:7344"`. |
| `password` | Panel password. Default: `""`. An empty password turns the login check off. The default file sets `"admin"`, change it. |

### [socks]

| Field | Description  |
|-|-|
| `listen_addr` (required) | `"host:port"` of the SOCKS proxy. Use `127.0.0.1` for this device only, `0.0.0.0` for everything on the LAN. Default file: `"127.0.0.1:10505"`. |
| `username`, `password` | Optional SOCKS authentication. Default: `""`. Either set both or leave both empty. |
| `direct_domains` | Domains that bypass the proxy. A leading period (`.example.com`) matches the domain and all of its subdomains, without it only the exact domain matches. Xray prefixes such as `geosite:` also work. Default: `[]`. |
| `direct_ips` | IP addresses and CIDRs that bypass the proxy. `geoip:` also works. Default: `[]`. |
| `direct_geosites` | Paths to files whose entries bypass the proxy. Each item is an absolute path or a path relative to the directory containing the settings file. The special item `"[local]"` adds common local-network ranges and `localhost` without needing a file. Default: `["[local]", "./geosite-ir.txt"]`. |
| `blocked_domains`, `blocked_ips` | Same formats as their `direct_` versions, but matching traffic is dropped. Default: `[]`. |
| `blocked_geosites` | Geosite file paths with entries to drop. It uses the same path rules and `[local]` option as `direct_geosites`. Default: `[]`. |

A geosite file is UTF-8 text with one entry per line. Blank lines and lines
starting with `#` are ignored. IPv4 and IPv6 addresses may include CIDR
prefixes but they must not include ports. A plain domain is an exact match, so
`google.com` matches only `google.com`. A leading period includes the domain and
its subdomains, so `.google.com` also matches `www.google.com` and
`accounts.google.com`, but not `google.com.test.org`. For example:

```
# exact domain
google.com

# domain and all subdomains
.google.com

# IPv4/6 networks or individual addresses
2.57.3.0/24
185.38.109.201
2a13:9540::/29
[fc00::]/7
```

The built-in `[local]` list includes `localhost` and its subdomains, the
`.local` and `.home.arpa` local-name suffixes, loopback, private IPv4,
link-local, IPv4 shared-address (CGNAT), IPv4/IPv6 multicast, IPv6 unique-local,
and unspecified addresses. IPv4-mapped IPv6 ranges are not included because Xray
interprets them as IPv4 while parsing CIDR prefixes. A missing or unreadable
geosite file is logged and skipped. Invalid individual lines are logged and
ignored.

### [configs]

| Field | Description  |
|-|-|
| `refresh_interval_min` (required) | Minutes between refreshes, counted from the end of the previous refresh. Default file: `60`. |
| `recheck_interval_min` | Minutes between rechecks of the active config. A successful refresh triggers one immediately and restarts this timer. `0` disables periodic rechecks. Default: `1`. |
| `crisis_timeout_min` | Minutes before crisis mode ends automatically. When the timeout expires, `crisis_check_urls` is checked directly first if it is non-empty; a failed check restarts the timeout and keeps crisis mode active. Must be finite and `0` or greater. `0` disables crisis mode and the outage freeze; any crisis or freeze that is already active ends immediately, and refreshes never start the direct `crisis_check_urls` checks. Default: `30`. |
| `crisis_check_urls` | A list of `{ url, status_code?, md5?, response_text? }` tables. It may be empty. When non-empty and `crisis_timeout_min` is greater than `0`, every refresh checks these URLs directly at its beginning and end (the end check is skipped when the start check fails); crisis-mode rechecks and crisis timeouts use them too. When empty, the refresh checks, crisis-mode rechecks and timeout checks are skipped, so a crisis ends only when its timeout expires, while the credibility-window freeze still lasts until a refresh is not a crisis. When `crisis_timeout_min` is `0`, none of these checks run. The same response rules as `check_urls` apply. Default: `https://www.google.com/generate_204` with `status_code = 204`. |
| `check_crisis_urls_during_refresh` | Whether every refresh checks `crisis_check_urls` directly at its beginning and end. Set it to `false` to skip both refresh-boundary checks; crisis-mode rechecks still use `crisis_check_urls` unless the list is empty. It has no effect when `crisis_check_urls` is empty or `crisis_timeout_min` is `0`. Default: `true`. |
| `max_checks_per_refresh` | Check at most this many randomly chosen configs per refresh. `0` means no limit. Default: `500`. |
| `credibility_window_duration_min` | Duration of each credibility window, independent of `refresh_interval_min`. Must be finite and positive. Default: `30`. |
| `n_credibility_windows` | How many of the latest credibility windows are remembered. A credibility window is successful when it has at least one check and none of its checks failed. One with no checks at all counts as failed. Must be `0` or greater. `0` disables the bonus and records no history. The history is frozen during an outage (see [Outage freeze during consecutive crises](#outage-freeze-during-consecutive-crises)). Default: `48`. |
| `max_consecutive_fails` | Remove a config after this many consecutive failed checks (individual checks, not credibility windows; a failed speed test counts as one). Must be `0` or greater. `0` disables automatic removal. The active and pinned configs are exempt. Default: `2`. |
| `deprive_timeout_min` | Keep a config removed by the consecutive-failure rule out of future source imports for about this many minutes (see `deprive_timeout_tolerance`). Its remaining time is shown in Settings, where it can be undeprived early. Must be finite and `0` or greater. `0` disables deprivation but not removal. Default: `720`. |
| `deprive_timeout_tolerance` | Minutes of randomness in the deprivation timeout. When a config gets deprived, its timeout is picked at random, separately for each config, between `deprive_timeout_min - deprive_timeout_tolerance` and `deprive_timeout_min + deprive_timeout_tolerance` minutes (never below 0). It has no effect when `deprive_timeout_min` is `0`. Must be finite and `0` or greater. `0` gives every config exactly `deprive_timeout_min`. Default: `120`. |
| `check_urls` (required) | A non-empty list of `{ url, status_code?, md5?, response_text? }` tables. A check passes only when every table passes. One table passes when the status code equals `status_code` (if given), the MD5 of the body equals `md5` (if given) and the body, read as UTF-8 plain text, equals `response_text` (if given; leading and trailing whitespace is ignored on both sides, so a trailing newline does not matter). If none of the three is given, any status from 200 to 399 passes. For example, `{ url = "http://detectportal.firefox.com/success.txt", response_text = "success" }`. The config's ping is the average response time across the list. Default file: four connectivity checks using YouTube's `generate_204`, Firefox's captive-portal success text, Microsoft's connectivity-test text and Apple's hotspot-detection success page. |
| `speed_test_urls` (required) | A non-empty list in the same format. Every response must match its own rules, so a truncated download does not count. The config's speed is the average of the download speeds for the list. Default file: an image from the Adobe blog with its MD5. |
| `top_configs_to_speed_test_after_refresh` | How many configs get a speed test after each refresh. `0` disables automatic speed tests. Default: `0`. |
| `max_concurrent_checks` (required) | Size of the parallel check pool. Default file: `8`. |
| `sources` (required) | List of `{ type = "file", path = "..." }` or `{ type = "url", url = "..." }`. A relative file path is relative to the directory containing the settings file. On Windows, write paths with forward slashes (`"C:/configs/list.txt"`) or as single-quoted TOML strings (`'C:\configs\list.txt'`), because backslashes are escapes in `"..."`. `local-configs.txt` is always included on top of this list. |

#### Filtering new configs

Six optional keys in `[configs]` decide which configs may be added when
sources are read. They are not in the default `settings.toml`.

- Name: `never_add_if_name_matches`, `only_add_if_name_matches`
- Address: `never_add_if_address_matches`, `only_add_if_address_matches`
- Share link: `never_add_if_share_link_matches`,
  `only_add_if_share_link_matches`

What each pattern is matched against:

- Name: the config's name as the panel shows it. This is the text after `#`
  in the share link (the `ps` field of a `vmess` link), URL-decoded. A link
  without a name is named after its server address.
- Address: the server address, written `host:port`, for example
  `46.249.98.49:443` or `example.com:8443`. The host is lowercase. An IPv6
  host is in brackets, for example `[2001:db8::1]:443`. There is no scheme,
  user, or query in it.
- Share link: the whole link exactly as it appears in the source, for
  example `vless://...#name`. Percent-encoding is not decoded. A `vmess://`
  link is base64, so only its `vmess://` prefix is readable in it; filter
  `vmess` links by name or address instead.

How the keys work:

- Every key takes either one string or a list of strings.
- `only_add_*`: a config is added only if the attribute matches at least one
  of the patterns.
- `never_add_*`: a config is never added if the attribute matches any of the
  patterns.
- For the same attribute you cannot set both the `never_add_*` and the
  `only_add_*` key. That is an error. Different attributes can be combined,
  and then a config must pass all of them.
- An empty list or an empty pattern is an error.
- The filters run on every new link from every source, including
  `local-configs.txt`, and on links you add in the panel's local configs.
  They run after the duplicate and blocked checks. The log line of each
  source tells how many links they skipped.
- Only adding is affected. Configs that are already in the list stay, even
  if they would be rejected now, and so does `local-configs.txt` itself. To
  get rid of them, remove them in the panel. Setting a local config as
  active by hand adds it regardless of the filters.

Pattern format: the patterns of these keys and the panel's regex search
(see [Search](#search)) use the same regular expression format and the same
engine, so a pattern that works in the panel works in `settings.toml`. It is the
Perl-style syntax that most developers know from other languages and tools, as
implemented by Python's `re` module. The everyday parts:

- `.` is any character, `\.` is a literal dot.
- `^` and `$` are the start and the end of the text.
- `[abc]`, `[a-z]`, `[^abc]` are character classes.
- `\d` is a digit, `\w` a letter, digit or underscore, `\s` whitespace
  and `\b` a word boundary.
- `*`, `+`, `?` and `{2,5}` repeat what comes before them.
- `a|b` means a or b, and `(...)` groups.

A pattern matches if it is found anywhere in the text (`re.search`), so use
`^` and `$` to match the start and the end. Matching is case-sensitive. To
ignore case, start the pattern with `(?i)`. The full syntax is in the Python
documentation:

- <https://docs.python.org/3/library/re.html#regular-expression-syntax>.

Patterns are checked when `settings.toml` is read, and an invalid one is an
error.

In TOML, write patterns as single-quoted literal strings. Then backslashes
are taken as they are: `'\d+'` works, while `"\d+"` needs `"\\d+"`.

```toml
[configs]
# never add configs whose name contains "test" (any case) or starts with "RU"
never_add_if_name_matches = ['(?i)test', '^RU']
# only add servers on port 443 or 8443
only_add_if_address_matches = ':(443|8443)$'
# never add shadowsocks links
never_add_if_share_link_matches = '^ss://'
```

### [xray]

The `[xray]` section is optional and is not included in the default
`settings.toml`. It applies a few useful client-side Xray options to every
config checked, speed-tested or served by v2tired. These options can improve
performance or help with DPI, but they can also break providers that do not
support them, so enable only what you need.

```toml
[xray]
mux_concurrency = 8
fragment = true
fragment_packets = "tlshello"
fragment_length = "100-200"
fragment_interval = "10-20"
tcp_fast_open = true
```

| Field | Description  |
|-|-|
| `mux_concurrency` | Enable Xray multiplexing with this many concurrent streams. `0` (the default) disables it. It is applied only to VLESS and VMess outbounds; some flows and servers do not support multiplexing. |
| `fragment` | Enable TCP fragmentation for the configured outbound. Default: `false`. The remaining fragment fields are ignored when this is `false`. |
| `fragment_packets` | `"tlshello"` to fragment only the TLS ClientHello, or a positive packet number/range such as `"1-3"`. Default: `"tlshello"`. |
| `fragment_length` | Byte length or range used for each fragment. Default: `"100-200"`. |
| `fragment_interval` | Delay or delay range between fragments in milliseconds. Default: `"10-20"`. |
| `tcp_fast_open` | Request TCP Fast Open for the outbound connection. Default: `false`. |

## Scoring

The score is recalculated from the latest check, the latest speed test, and the
recorded credibility-window history.

Each config stores the outcomes of up to `n_credibility_windows` completed
credibility windows. Each one lasts `credibility_window_duration_min`
minutes, independently of the refresh schedule. The config also stores the
average response time of its latest check URLs and the result of its latest
speed-test URLs. A credibility window is successful (`1`) when it had at
least one check and none failed, and a failure (`0`) when it had one or
more failed checks or no checks at all.

A newly added config starts with an empty history. It grows by one entry per
completed credibility window, even when no checks ran (those credibility
windows count as failed).

Checks can come from refreshes, rechecks of the active config, and the check
actions in the panel.

The score is the sum of three components:

```
check_score = 1 / (avg_ping + 1)
              or 0 if no check has run or the latest check failed

speed_score = speed_mib / (speed_mib + 2)
              or 0 if the latest speed test failed or has never run,
              or if the latest check failed

bonus       = passed / n_credibility_windows
              or 0 when n_credibility_windows is 0

score       = check_score + speed_score + bonus
```

`passed` is the number of successful credibility windows among the latest
`n_credibility_windows` recorded credibility windows. The bonus always
divides by `n_credibility_windows` (a constant), not by the number already
completed, so a new config takes time to reach its full bonus.

When `n_credibility_windows = 0`, v2tired does not calculate or add a bonus and
keeps no credibility-window history.

The check component rewards a quick response and is less than 1. For example, a
successful check in 0.5 seconds contributes `1 / 1.5 = 0.6667`. A missing check
or a failed latest check contributes 0.

The speed component rewards a fast download and is less than 1. For example, a
successful speed test at 4 MiB/s (32 Mbps) contributes `4 / 6 = 0.6667`. A
failed speed-test attempt contributes 0 and also fails the config's ping,
so the check component becomes 0 too. A failed connectivity check does not
change the stored speed-test result, but while the latest check has failed the
speed component is 0. When no speed test has ever run, the speed component is
also 0. The component is based on the latest speed-test attempt, not on an
earlier successful test.

The bonus is between 0 and 1. With the default history of 24 credibility
windows, each successful credibility window contributes `1 / 24` to the
bonus until it leaves the recorded history.

### Worked example

A new config passes its first check in 0.5 seconds, and its first
credibility window completes successfully:

- Check component: `1 / 1.5 = 0.6667`.
- Bonus: `1 / 24 = 0.0417`.
- Score: `0.7083`.

Its speed test measures 4 MiB/s:

- Speed component: `4 / 6 = 0.6667`.
- Score: `1.3750`.

Its second credibility window also completes successfully (a check ran in
it and passed), and its latest check takes 0.4 seconds:

- Check component: `1 / 1.4 = 0.7143`.
- Bonus: `2 / 24 = 0.0833`.
- The previous successful speed test still contributes `0.6667`.
- Score: `1.4643`.

### Consecutive-failure removal

Every config counts its consecutive failed checks. Each failed check adds one,
and a passed check resets the count to zero. Checks come from refreshes,
rechecks of the active config and the check actions in the panel, and every
check counts. A failed speed test also counts as a failed check: it sets the
config's ping to failed, adds a consecutive failure and marks its
credibility window failed.

When the count reaches `max_consecutive_fails`, the config is removed. The
active and pinned configs are exempt. With `deprive_timeout_min` greater than
zero, the removed config is also recorded as deprived and is skipped when
links are imported from local files or URLs. The timeout is picked at random
for each config between `deprive_timeout_min - deprive_timeout_tolerance` and
`deprive_timeout_min + deprive_timeout_tolerance` minutes (never below 0), so
configs removed together do not all come back at the same moment. It starts
when the config is removed and survives restarts. It expires automatically, or
you can undeprive one config or all of them in Settings. Setting
`deprive_timeout_min = 0` disables this temporary source exclusion. Set
`max_consecutive_fails = 0` to disable automatic removal altogether.

A refresh canceled by a failed direct crisis check (when those checks are
enabled), one that fails every sampled config check, or one canceled because
the network is down is a **crisis**. v2tired restores the pre-refresh
credibility-window histories and consecutive-failure counts. Those failed
checks therefore do not count towards removal or enter the credibility-window
history, and the refresh does not switch the active config. Failed pings
are kept. Speed-test results remain the last actual speed-test results; a
failed connectivity check does not mark an unattempted speed test as failed.

### Outage freeze during consecutive crises

The first crisis (potentially among many in a row) starts an **outage freeze**.
While it lasts, every config's credibility-window history and
consecutive-failure count stay as they were: no credibility window closes
(empty or not), and rechecks and panel checks do not change them. The
credibility-window clock is paused too.

The freeze lasts through any number of consecutive crises, so a long outage
cannot fill the histories with failures. It ends when a refresh is not a crisis.
That refresh's own checks are recorded normally, then the clock resumes where it
stopped, so the time spent frozen does not close a credibility window. The
freeze is saved in `state.toml`, so it also survives a restart.

Setting `crisis_timeout_min` to `0` disables the outage freeze. It is never
started, and an existing one ends immediately (its paused time does not count
towards a credibility window).

### How scores are used

- Sorting: at the end of a refresh configs are sorted by score, highest first.
  Ties are broken by the latest average response time, lowest first. Clicking a
  column header in the home page or settings tables sorts by that column, and
  clicking it again reverses the order. When sorting by speed, measured speeds
  come first, then `N/A` (never tested), then `failed`.
- Choosing the active config: after a refresh, the first config in that order
  whose latest check passed becomes active, if "auto select" is on.
- Speed tests: only configs that passed a check in the same refresh are
  candidates, highest score first. "speed test top N configs" in the main menu
  speed tests the best-scoring working configs on demand and can activate the
  fastest one among them.
- Pruning: the consecutive-failure rule is checked at the end of a refresh,
  when a config fails during a recheck, after checks requested from the control
  panel, and after on-demand speed tests. The active and pinned configs are
  exempt.

## Control panel

Log in with the panel password, then:

- The home page lists configs with name, score, ping, speed and
  credibility. The strip at the top shows the total number of configs and how
  many are working (their latest ping passed). Credibility is the score bonus
  as a percentage (a bonus of 0.79 shows as `79%`), and `N/A` when
  `n_credibility_windows` is `0`. Search by name or share link (see
  [Search](#search)). The table is split into pages. Each row can be activated, pinned to the top, removed, blocked (removed
  and never added again), copied, checked, speed tested, or have its details
  shown in a popup. The speed column shows `N/A` until a speed test
  has actually been attempted, and `failed` only when that speed test itself
  failed. A failed connectivity check does not turn an untested speed
  into `failed`, while a failed speed test also makes the ping `failed`.

- Use "select configs" in the main menu to show the checkboxes, then select
  one or more rows to check, speed test, copy, pin, unpin, remove or
  block all selected configs. Selected configs stay at the top of the list
  (below the active config, above the pinned ones) until you unselect them.
  Clearing the selection hides the checkboxes and the selection bar.

- The main menu can start or cancel a refresh, show logs, clear everything
  and refresh, clear every config whose latest check failed, copy working
  or all configs into `local-configs.txt`, speed test the top N best-scoring
  working configs as a running task (optionally activating the fastest one;
  the checkbox starts checked only when "auto select highest score" is on),
  toggle "auto select highest score", show this README.md, open the settings,
  or shut v2tired down. When there is enough space in the title bar (for
  example on desktop or a phone in landscape), an icon-only "show logs"
  button also sits to the left of search; the main menu item remains.

- A refresh, every manual check or speed-test batch, and "speed test top N
  configs" are running tasks. While at least one task is running, a clock
  button appears in the title bar to the left of search and blinks between
  full and half opacity. It opens "running tasks (N)", which lists each task
  with its name, current stage, progress bar and a cancel button. When the
  last task finishes, the open window shows "no running tasks". Canceling a
  manual check or speed test stops the remaining work but keeps the check
  times and speed-test results that already finished; it does not restore the
  values from before the task. Canceling also interrupts in-flight downloads
  and checks immediately. Canceling a refresh works like the refresh cancel
  action in the main menu.

- Settings holds the color palette (flamingo, penguin, chicken, panda and the
  dark blue night-time raven theme), the local configs, the `settings.toml`
  editor (including routing rules), the blocked configs and the deprived
  configs. The titles of the blocked and deprived sections show how many
  entries they hold. All settings tables can be searched (see
  [Search](#search)) and sorted by clicking a column header, are split into
  pages, support row selection and bulk actions, and offer per-entry actions.
  The "select configs", "unblock all"
  or "undeprive all" and search buttons sit in the section header, aligned
  with its title. Selection mode and same-page Shift-click range selection
  work in these tables as they do on the home page. Deprived configs show a
  live remaining-time countdown and
  can be undeprived individually or all at once.
  The log-level selector takes effect immediately for Python and Xray; the
  command-line setting is used again on the next restart. The log dialog is
  opened from the home page three-dots menu or the log button in the title bar.
  Clicking its dimmed background closes it.

- Local configs are the share links in `local-configs.txt`. The list is split
  into pages and can be searched. The add button takes any pasted text: valid share links are added, everything else is ignored. The
  links are always saved to `local-configs.txt`, but a link that the add
  filters reject is not added to the config list. The select button next to
  it works like "select configs" on the home page: select entries to check,
  speed test, copy or remove them (pinning and blocking are only
  for the home page). The selection bar appears when selection mode starts;
  same-page Shift-click selects a range, and "select all matching" selects
  every matching entry.

- "show README.md" in the main menu shows this file, read from the script's
  folder each time, with formatting. Images next to it (a relative path
  such as `docs/panel.png`) are served from that folder, and no extra
  download is needed. Markdown tables take their column proportions from
  trailing whitespace in the header row: `| Argument | Description   |` makes
  the description column three times as wide as the argument column. The extra
  whitespace is not displayed. Cells wrap long text, and tables scroll
  horizontally on narrow screens instead of squeezing the columns further.

### Search

The search bar on the home page and the search boxes of the local, blocked and
deprived configs in the settings (opened with their search buttons) work the
same way. They look at the name and the share link of each config (not at the
server address).

- By default the text is a plain, case-insensitive substring search.
- The `.*` button next to the box turns on regex mode. It is off whenever the
  page is loaded. In regex mode the text is a regular expression in the format
  described under "Filtering new configs". It matches if it is found anywhere
  in the name or the share link, and it is case-sensitive, so start it with
  `(?i)` to ignore case. v2tired evaluates it with the same engine as the
  `settings.toml` filters, so you can try a filter pattern here before putting
  it into `settings.toml`. An invalid expression shows the error and matches
  nothing.

## Control panel API

The control panel communicates with the Python process through a small JSON
HTTP API under `/api/`. The API is also available to scripts, so you can
automate refreshes, config management and runtime settings without scraping
the HTML page. It listens on the same address and port as the control panel.

### Authentication and request format

Except for login, API routes require a panel session. Send a JSON object in the
body of each `POST` request and read a JSON object from the response. `GET`
requests have no body. A successful login sets an HTTP-only session cookie;
keep and send that cookie on later requests. An unauthenticated request returns
HTTP `401`, an unknown route returns `404`, and invalid request data returns
`400`. API errors have an `error` field.

For example, with the default local panel address and password:

```sh
curl -c cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"password":"admin"}' \
  http://127.0.0.1:7344/api/login

curl -b cookies.txt http://127.0.0.1:7344/api/status

curl -b cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"level":"debug"}' \
  http://127.0.0.1:7344/api/log_level
```

### Read-only routes

| Method and route | Purpose  |
|-|-|
| `GET /api/status` | Runtime summary: refresh state, running tasks (id, name, stage and progress), active config, SOCKS address, config and working counts, next refresh time and alerts. |
| `GET /api/configs` | Current config rows and their score, ping, speed-test, credibility and selection data. Returns `rev` and `configs`. |
| `GET /api/logs?after=N` | Log lines newer than sequence number `N`, plus the latest sequence number. Omit `after` to read from the beginning of the retained ring buffer. |
| `GET /api/settings` | Current `settings.toml` text, version, active log level, blocked entries and deprived entries with absolute expiry and remaining seconds. |
| `GET /api/local` | Entries in `local-configs.txt`, each with `key`, `name` and `share_link`. |
| `GET /api/readme` | Current README text. |

### Actions

All action routes below use `POST` with a JSON object. A config can be named
with a single `key` or a `keys` array. Operations on blocked and deprived
configs also accept `{"all":true}`.

| Route   | Body   | Purpose       |
|-|-|-|
| `/api/login` | `{"password":"..."}` | Create a session cookie. |
| `/api/settings` | `{"text":"...settings.toml contents..."}` | Validate, save and apply settings. |
| `/api/log_level` | `{"level":"error"}`, `warning`, `info` or `debug` | Change Python and Xray log verbosity at runtime. It is not written into `settings.toml`; the command-line level applies after restart. |
| `/api/details` | `{"key":"..."}` | Return parsed connection details and the latest check, speed-test and credibility values for a config in any panel list. |
| `/api/activate` | `{"key":"..."}` | Activate a config from the main list. |
| `/api/pin` | `{"key":"...","pinned":true}` or `{"keys":[...],"pinned":false}` | Pin or unpin configs. Omit `pinned` to toggle each selected config. |
| `/api/remove` | `{"key":"..."}` or `{"keys":[...]}` | Remove configs from the current list. |
| `/api/block` | `{"key":"..."}` or `{"keys":[...]}` | Remove configs and prevent source imports from adding them again. |
| `/api/unblock` | `{"key":"..."}`, `{"keys":[...]}` or `{"all":true}` | Unblock one, several or all blocked configs. |
| `/api/undeprive` | `{"key":"..."}`, `{"keys":[...]}` or `{"all":true}` | End the temporary source exclusion for one, several or all deprived configs. |
| `/api/check` | `{"key":"...","speed":false}` or `{"keys":[...],"speed":true,"check":false}` | Queue checks and/or speed tests for current configs as a running task. Set `speed` to `true` to also run speed tests, or set `check` to `false` for a speed test only. The response includes the task `id`. |
| `/api/speed_test_top` | `{"count":50,"activate":true}` | Speed test the best-scoring working configs as a running task, clamped between 0 and the number of working configs. With `activate`, the fastest tested config that passed becomes active unless every tested config failed. The response includes the task `id` when there is work to do. |
| `/api/search` | `{"pattern":"...","scope":"configs"}`, or a `scope` of `"local"`, `"blocked"` or `"deprived"` | Regex-search names and share links of the current configs (the default), local configs, blocked configs or deprived configs; returns matching config keys. |
| `/api/refresh` | `{}` | Start a refresh. |
| `/api/clear_refresh` | `{}` | Clear the current config list and refresh from sources. |
| `/api/cancel_refresh` | `{}` | Cancel a running refresh. |
| `/api/cancel_task` | `{"id":1}` | Cancel the running task with that id. Tasks already finished return `ok: false`. |
| `/api/clear_failing` | `{}` | Remove every config whose latest check failed, regardless of consecutive failures. |
| `/api/auto_select` | `{"value":true}` | Enable or disable automatic selection of the highest-scoring working config. |
| `/api/quit` | `{}` | Shut down v2tired and its proxy process. |
| `/api/local/add` | `{"text":"...share links or pasted text..."}` | Extract valid share links and append them to `local-configs.txt`. |
| `/api/local/remove` | `{"key":"..."}` or `{"keys":[...]}` | Remove local share links. |
| `/api/local/check` | `{"keys":[...],"speed":true,"check":false}` | Add selected local configs to the current list if needed, then check and/or speed test them. |
| `/api/local/activate` | `{"key":"..."}` | Activate a config from `local-configs.txt`. |
| `/api/local/from_configs` | `{"mode":"working"}` or `{"mode":"all"}` | Copy working configs, or every current config, into `local-configs.txt`. |

Most state-changing actions return `{"ok":true}` and often a `count` or
`note`. Checks, speed tests and refreshes run asynchronously as running tasks;
poll `/api/status` and `/api/configs` to observe their progress and results. A
manual check or speed test returns the task `id`, which can be passed to
`/api/cancel_task`.
The `rev` field changes when config state changes and can be used to avoid
re-fetching the config list unnecessarily. Treat config keys as opaque
identifiers and pass share links back only to endpoints that explicitly accept
text or links.
