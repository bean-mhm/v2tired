# v2tired

v2tired is a single-file Python tool for Linux and Termux that keeps a SOCKS
proxy running through the best working V2Ray config it can find.

It gathers share links (`vless`, `vmess`, `trojan`, `ss`) from local files and
URLs, checks each one through a temporary Xray process, and scores them on
reliability, response time and download speed. It switches the proxy to the
top-scoring config and rechecks the active one regularly. If that config
fails, it falls back to the next best config or starts a refresh.

A built-in web control panel works on desktop and mobile. From it you can
browse and manage configs, edit settings and routing rules (direct and blocked
domains and IPs), keep a list of local configs, and view logs.

> IMPORTANT NOTICE: if you want to route this device's traffic through v2tired,
> make sure v2tired is excluded and not routed through itself! for example, use
> direct connections for 'python', 'python3', 'py', and 'xray'. on Android, tell
> your VPN to bypass the Termux app.

## Requirements and quick start

- Linux or Termux (Android).
- Python 3.8 or newer. Python older than 3.11 also needs the `tomli` package.
- Python built with `ssl`, and a system CA certificate bundle.
- Internet access for the first run: v2tired downloads the Xray binary into
  `xray-bin/` and the control panel fonts into `fonts/` (the fonts are
  optional, the panel works without them).

```
python3 v2tired.py
```

On the first run a default `config.toml` is created next to the script. Then
open the control panel at `http://127.0.0.1:7344/` (default password: `admin`)
and point your applications at the SOCKS proxy `127.0.0.1:10505`.

Command line options:

- `-c FILE`, `--config FILE`: use FILE instead of the default `config.toml`.
- `--update-xray`: force download and install the latest Xray release before
  starting.

Files next to the script:

- `config.toml`: your settings (described below).
- `state.toml`: configs, scores, check history, blocked configs and the active
  config. Managed automatically, saved a few seconds after every change.
- `local-configs.txt`: your own list of share links, one per line. It is read
  on every refresh.
- `xray-bin/`, `fonts/`: downloaded Xray release and panel fonts.

## How it works

### Refresh

A refresh runs at startup, when you ask for one in the panel, when no working
config is active, and every `refresh_interval_min` minutes (the timer restarts
when a refresh finishes). It has these phases:

1. Read sources. `local-configs.txt` is always read first, then each entry of
   `sources` in order. Files are read directly. URLs are fetched directly
   first and, if that fails, through the currently active config. A source can
   be plain text or a base64 subscription. Lines and share links that cannot be
   parsed are ignored, the valid ones are kept. New links are added unless they
   are duplicates or blocked.
2. Check. Every config (or a random sample of `max_checks_per_refresh`) is
   checked in parallel, `max_concurrent_checks` at a time. A check starts a
   throwaway Xray process that only uses that one config, then downloads
   `check_url` through it. The check passes when the response matches the
   rules of `check_url` (see below).
3. Speed test. The best `top_configs_to_speed_test` configs that passed in this
   refresh download `speed_test_url`, and their speed is measured.
4. Finish. Configs whose score is below `min_score` are removed (pinned
   configs are never removed), the list is sorted, and when "auto select" is
   on the proxy switches to the best config whose latest check passed.

If every sampled config fails its check, v2tired assumes the problem is your
connection and not the configs: scores and check history from that refresh are
restored and nothing is removed.

### Recheck of the active config

Every `recheck_active_config_interval_min` minutes (skipped while a refresh is
running):

- With an active config: it is checked again. If it passes, nothing else
  happens. If it fails, the highest-scoring other config whose latest check
  passed is checked. If that passes, the proxy switches to it. Otherwise a
  refresh starts.
- Without an active config: the highest-scoring config is checked. If it
  passes, it becomes active. Otherwise a refresh starts.

Both timers (refresh and recheck) use a clock that is not affected by changes
of the system time and keeps counting while the device sleeps
(`CLOCK_BOOTTIME`, or the monotonic clock where it is not available). This
matters on Android, where the wall clock can jump and a suspended process
would otherwise lose track of how long it has been waiting.

### The proxy

The long-running Xray process serves the SOCKS proxy through the active
config. If it dies unexpectedly it is restarted (after three restarts it gives
up and shows an alert). Routing is decided per connection, in this order:

1. blocked domains and IPs are dropped,
2. direct domains and IPs bypass the proxy,
3. everything else goes through the active config.

## config.toml reference

The file is validated whenever it is read. Unknown keys and sections are
errors, and the settings editor in the panel refuses to save an invalid file.
Changes saved from the panel apply immediately.

Keys marked "required" must be present. All others have the default shown.

### [general]

- `log_level` (required): `"error"`, `"warning"`, `"info"` or `"debug"`.
  Default file: `"info"`.
- `verify_tls` (required): verify TLS certificates of checks, speed tests and
  source downloads. Default file: `true`.
- `timeout_sec` (required): overall time limit in seconds for one request
  (connecting, redirects and the whole download). Default file: `10.0`.
- `max_redirects` (required): how many HTTP redirects to follow.
  Default file: `10`.

### [control_panel]

- `listen_addr` (required): `"host:port"` of the web panel, IPv6 as
  `"[::1]:port"`. Default file: `"127.0.0.1:7344"`.
- `password`: panel password. Default: `""`. An empty password turns the login
  check off. The default file sets `"admin"`, change it.

### [socks]

- `listen_addr` (required): `"host:port"` of the SOCKS proxy. Use `127.0.0.1`
  for this device only, `0.0.0.0` for everything on the LAN.
  Default file: `"127.0.0.1:10505"`.
- `username`, `password`: optional SOCKS authentication. Default: `""`. Either
  set both or leave both empty.
- `direct_domains`: domains that bypass the proxy. A leading period
  (`.example.com`) matches the domain and all of its subdomains, without it
  only the exact domain matches. Xray prefixes such as `geosite:` also work.
  Default: a built-in list (localhost and some Iranian sites).
- `direct_ips`: IPs and CIDRs that bypass the proxy, `geoip:` also works.
  Default: private and loopback ranges and a few addresses.
- `blocked_domains`, `blocked_ips`: same formats, but these are dropped.
  Default: `[]`.

### [configs]

- `refresh_interval_min` (required): minutes between refreshes, counted from
  the end of the previous refresh. Default file: `60`.
- `recheck_active_config_interval_min`: minutes between rechecks of the active
  config. Default: `2.0`.
- `max_checks_per_refresh`: check at most this many randomly chosen configs
  per refresh. `0` means no limit. Default: `1000`.
- `n_recorded_checks_for_bonus`: how many of the latest checks of each config
  are remembered and used for the reliability bonus. Must be at least 1.
  Default: `24`.
- `max_score`: the score ceiling, see "Scoring". Default: `5.0`.
- `max_score_smoothing`: how softly the ceiling is approached, `0` is a hard
  cut. Must be 0 or more. Default: `0.5`.
- `min_score` (required): configs below this score are removed. Default file:
  `-0.5`.
- `fail_penalty`: subtracted from `score_base` for every failed check.
  Default: `0.25`.
- `check_url` (required): a table `{ url, status_code?, md5? }`. A check passes
  when the status code equals `status_code` (if given) and the MD5 of the body
  equals `md5` (if given). If neither is given, any status from 200 to 399
  passes. Default file: the YouTube `generate_204` URL with `status_code = 204`.
- `speed_test_url` (required): same format. The body must match `md5` when it
  is given, so a truncated download does not count. Default file: an image
  from the Adobe blog with its MD5.
- `top_configs_to_speed_test` (required): how many configs get a speed test
  per refresh, `0` disables speed tests. Default file: `10`.
- `max_concurrent_checks` (required): size of the parallel check pool.
  Default file: `8`.
- `sources` (required): list of `{ type = "file", path = "..." }` or
  `{ type = "url", url = "..." }`. In paths, a relative path is relative to the
  script's directory. `local-configs.txt` is always included on top of this
  list.

Upgrading: `refresh_interval_sec` and `recheck_active_config_interval_sec` were
renamed to `refresh_interval_min` and `recheck_active_config_interval_min` and
now count minutes. `score_decay_rate` no longer exists. v2tired stops with an
explanation if it finds one of these old keys.

## Scoring

Every config stores:

- `score_base`: points earned by checks and speed tests (starts at 0).
- `score_offset`: your manual adjustment, set per config from the panel
  (starts at 0).
- the pass/fail outcome of its latest checks, at most
  `n_recorded_checks_for_bonus` of them, oldest first.
- the response time of its latest check (`999` means the latest check failed)
  and its latest download speed.

### What changes `score_base`

Each event is applied as soon as it happens. Nothing decays with time.

- A check passes in `t` seconds: `score_base += 1 + 1 / (t + 1)`. A faster
  response is worth up to 2 points, a slow one just over 1. Then, if
  `score_base` is negative, it is set to 0.
- A check fails: `score_base -= fail_penalty`, the speed is reset to "N/A", and
  the response time is set to 999. If the config's score is now below
  `min_score` and the config is not pinned, it is removed.
- A speed test completes at `s` MiB/s: `score_base += s / (s + 2)`. This is
  worth less than 1 point however fast the connection is (2 MiB/s gives 0.5,
  8 MiB/s gives 0.8). A failed speed test changes nothing.

Every check, whether it passed or failed, is also appended to the config's
check history, and the history is cut to the latest
`n_recorded_checks_for_bonus` entries. Speed tests are not checks and are not
recorded. Checks come from refreshes, from rechecks of the active config
and from the check actions in the panel (including "speed test top 10").

### The score

```
bonus     = (passed checks among the last n_recorded_checks_for_bonus)
            / n_recorded_checks_for_bonus
unclamped = score_base + bonus + score_offset
score     = smoothmin(unclamped, max_score, max_score_smoothing)
```

The bonus always divides by `n_recorded_checks_for_bonus`, even when fewer
checks have been recorded so far, so a new config has to earn a full bonus.
The window is counted in checks, not in time: with the defaults the active
config fills 24 checks in about 48 minutes, a config that is only checked by
refreshes needs 24 refreshes.

`smoothmin` is a smooth version of `min` (a quartic polynomial):

```python
def smoothmin(a, b, k):
    k *= 16 / 3
    if k <= 0:
        return min(a, b)  # no smoothing
    h = max(k - abs(a - b), 0) / k
    return min(a, b) - h * h * h * (4 - h) * k / 16
```

With the defaults (`max_score = 5.0`, `max_score_smoothing = 0.5`) the score
follows `unclamped` up to about 2.33, bends gradually, and is exactly 5.0 from
7.67 upwards:

```
unclamped   2.0    3.0    4.0    5.0    6.0    7.0    8.0
score       2.00   2.99   3.86   4.50   4.86   4.99   5.00
```

In general the curve is untouched below `max_score - smoothing * 16 / 3` and is
flat at `max_score` above `max_score + smoothing * 16 / 3`. Because
`score_base` has no decay, healthy configs eventually all reach the ceiling.
Configs with equal scores are ordered by their response time (see below), so a
higher `max_score` keeps configs apart for longer.

### Worked example

A new config passes its first check in 0.5 s:

- `score_base = 1 + 1 / 1.5 = 1.6667`, bonus `1 / 24 = 0.0417`, score `1.7083`.

Its speed test measures 4 MiB/s:

- `score_base += 4 / 6`, so `score_base = 2.3333`, score `2.375`.

Its second check passes in 0.4 s:

- `score_base += 1 + 1 / 1.4`, so `score_base = 4.0476`. The bonus is
  `2 / 24 = 0.0833`, `unclamped = 4.131`, score `3.9611`.

### How scores are used

- Sorting: at the end of a refresh configs are sorted by score, highest first.
  Ties are broken by the latest response time, lowest first. The panel table
  can also be sorted by name, check time or speed.
- Choosing the active config: after a refresh, the first config in that order
  whose latest check passed becomes active, if "auto select" is on.
- Speed tests: only configs that passed a check in the same refresh are
  candidates, highest score first.
- Pruning: `min_score` is compared with the full score (including bonus and
  offset). Pruning happens at the end of a refresh and right after a failed
  check. Pinned ("never remove") configs are never pruned.

## Control panel

Log in with the panel password, then:

- The home page lists configs with name, score, check time and speed. Search
  by name or share link. 100 rows are shown first and "show more" adds 200
  each time. Each row can be activated, pinned ("never remove"), removed,
  blocked (removed and never added again), copied, checked, checked with a
  speed test, or given a score offset.
- The main menu can start or cancel a refresh, speed test the top 10 configs,
  clear everything and refresh, clear failing configs, copy working or all
  configs into `local-configs.txt`, toggle "auto select highest score", open
  the settings, or shut v2tired down.
- Settings holds the color palette, the local configs, the `config.toml`
  editor (including routing rules), the list of blocked configs and the logs.
- Local configs are the share links in `local-configs.txt`. The list shows 3
  entries first and "show more" adds 200 each time. The add button takes any
  pasted text: valid share links are added, everything else is ignored.
