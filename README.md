# rawhttp

A low-level, memory-safe raw-socket HTTP client written in C, built for HTTP
request smuggling / desync research. No libcurl, no normalization — `rawhttp`
writes exactly the bytes you give it, which is what makes CL.TE, TE.CL,
CL.CL, TE.TE, 0.CL, and CL.0 desync payloads possible in the first place.

```
$ ./rawhttp --smuggle cl.te --target victim.lab:80 --probe
--- cl.te payload, sending 97 bytes to victim.lab:80 ---
00000000  50 4f 53 54 20 2f 20 48  54 54 50 2f 31 2e 31 0d  |POST / HTTP/1.1.|
...
--- then a probe request, same connection ---
--- received N bytes ---
HTTP/1.1 200 OK
...
```

## Documentation

- **[docs/USAGE.md](docs/USAGE.md)** — full, example-driven guide to every
  mode and flag. Start here.
- **[docs/SMUGGLING.md](docs/SMUGGLING.md)** — CL.TE / TE.CL / CL.CL / TE.TE /
  0.CL / CL.0 / CSD theory, payload anatomy, and how to confirm a desync.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — module map, request
  lifecycle, and the design decisions behind the non-obvious parts.

## Modes

- **Normal** — `rawhttp [-X METHOD] [-H 'K: V'] [-d DATA] URL`: a real
  HTTP/1.1 client (chunked/Content-Length aware, TLS with verification on).
- **Raw** — `--raw FILE --target host:port`: sends FILE's bytes verbatim,
  zero normalization. `--raw2` sends a second payload on the same connection.
- **Smuggle** — `--smuggle cl.te|te.cl|cl.cl|te.te|0.cl|cl.0 --target host:port`:
  generates and sends a desync payload. For `te.te`, `--te-obfs NAME` picks
  the TE-header obfuscation to try. `0.cl` emits a plain POST whose body the
  front-end ignores (length 0) but the back-end reads per `Content-Length`;
  a `--cl1` larger than the body turns it into the timing-based 0.CL probe.
  `cl.0` is the mirror (front-end forwards the body, back-end ignores it and
  runs the body as a standalone request). `--probe` fires a follow-up on the
  same connection to confirm a desync happened.
- **CSD** — `--csd --target host:port`: client-side desync detector (James
  Kettle's *Browser-Powered Desync Attacks*). Targets a single server that
  ignores the body on some endpoint yet keeps the connection alive. Sends a
  keep-alive poison POST + a follow-up on one connection, compares the
  follow-up's response against a clean baseline, and prints a
  **vulnerable / clean / inconclusive** verdict — no front/back chain needed.
  `--pause MS` adds **pause-based CL.0** detection: split the request and watch
  for the server answering the head before the body arrives (`--pause-at N` sets
  the split offset).
- **HTTP/2** — `--h2 --target host:port`: a general HTTP/2 client that sends
  one request on stream 1 (TLS + ALPN `h2` by default, `--h2c` for cleartext
  prior-knowledge) and decodes the response. Like the rest of the tool it does
  **no** validation — headers (`-H`) are HPACK-encoded verbatim, so uppercase
  names, bogus lengths and embedded CR/LF all go on the wire as given.
- **H2 downgrade smuggle** — `--h2smuggle cl|te|crlf --target host:port`:
  desyncs an HTTP/2 front-end against its HTTP/1.1 back-end. `cl` advertises a
  `content-length` shorter than the real DATA body; `te` injects
  `transfer-encoding: chunked` (illegal in H2, but forwarded by lax
  front-ends); `crlf` embeds CR/LF in a header value to split the downgraded
  request. `--smuggled` sets the dangling bytes, `--path`/`--smuggle-host` the
  `:path`/`:authority`.
- **Fuzz** — `--fuzz FILE --target host:port`: replays a mutation corpus
  against a marker-based template, diffs each result against a baseline.
- **Scan** — `--scan-file FILE --concurrency N`: fetches many URLs in
  parallel (pthreads), one result line each.

Global flags (all modes): `--timeout MS`, `--proxy host:port`,
`--output raw|pretty|json`, `--insecure`, `--timing`. Run `./rawhttp --help`
for everything, or see [`examples/`](examples/) for ready-to-use payloads.

## Interactive TUI

Prefer configuring and running interactively? Launch the built-in,
Vim-inspired terminal UI:

```sh
./rawhttp -T          # or: ./rawhttp --tui
```

It is an **optional front-end over the exact same engine** — same networking,
same raw-byte preservation — not a second client. Pick a mode from a menu,
fill in only the options that mode supports, run it, and inspect the request
and response in two scrollable windows. `j/k` scroll, `gg`/`G` jump,
`Ctrl+w w` switches windows, `i` edits a field, `?` opens help, `q` quits.
After a request you can edit it and resend (a Repeater) — in Normal and HTTP/2
modes; the smuggling modes get a full-screen payload composer with a live
preview of the assembled request.
Work on several requests side by side in **tabs**: `gn` new, `gx` close,
`gr` rename, `gt`/`gT` switch — each tab has its own mode, options, proxy and
running request. Fuzz and Scan show a scrollable results log instead of a request/response
split. The CLI is completely unchanged; the TUI just collects input and calls
the same functions. See [docs/USAGE.md](docs/USAGE.md#interactive-tui-rawhttp--t)
for the full key map and workflow.

## Build

Requires a C11 compiler and OpenSSL development headers (`libssl-dev` on
Debian/Ubuntu; already present via the base `openssl` package on Arch). The
TUI additionally needs ncurses development headers (`libncurses-dev` /
`ncurses`); it is on by default and can be turned off.

```sh
make            # release build -> ./rawhttp (CLI + TUI)
make TUI=0      # CLI-only build, no ncurses dependency
make debug      # ASan + UBSan build
make test       # build + run the unit suite (ASan/UBSan)
make clean
```

A `TUI=0` build keeps every CLI feature; `-T`/`--tui` then prints a short
"not compiled in" message. The static library and the test suite never link
ncurses — only the final CLI binary does.

Fuzzing (optional):

```sh
make fuzz          # libFuzzer targets -> build/fuzz/ (needs clang)
make fuzz-replay   # gcc + ASan: replay the seed corpus once (no clang)
```

CI (`.github/workflows/ci.yml`) runs the release build, unit tests, corpus
replay, and a short libFuzzer smoke run on every push and pull request.

## Legal

Only point this at hosts you own or are explicitly authorized to test (e.g.
your own lab, the PortSwigger Web Security Academy). Sending smuggling or
fuzzing payloads at systems without authorization is illegal.

## License

MIT — see [LICENSE](LICENSE).
