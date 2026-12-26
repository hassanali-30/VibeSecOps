# VibeSecOps

VibeSecOps is a local application security review tool written in Rust. It checks supported source files without running the target application, reviews response headers for a loopback website, checks recent local Git history for possible secret exposure, and produces recommendations from 27 security controls.

The source review uses bounded, line based checks. A finding is a review signal, not proof that an application is exploitable. A clean scan does not verify runtime behavior or manual controls.

## Requirements

Install the Rust toolchain with `rustup` and make sure `cargo` is on your PATH. The interface and CLI do not require Python.

## Run from this checkout

```sh
cargo run -- gui
```

Then open `http://127.0.0.1:8765`. The interface binds to loopback only. Source file uploads are reviewed locally; the originals are not changed. The safe correction action creates a ZIP copy and leaves the uploaded originals untouched.

CLI examples:

```sh
cargo run -- source examples/sample_app
cargo run -- web http://127.0.0.1:8000/
cargo run -- recommendations examples/sample_app
cargo run -- recommendations examples/sample_app --history
```

To try the header review against a local fixture, start `cargo run --example demo_web`, then run `cargo run -- web http://127.0.0.1:8766/secure` in another terminal. The `/insecure` route intentionally omits headers so the review can show findings.

Reports are JSON by default. Source, web and history commands also support `--format sarif`; `--output FILE` refuses to overwrite an existing path. `--fail-on` accepts `info`, `low`, `medium`, `high`, or `none`.

## Build and check

```sh
cargo test
cargo build --release
```

## Scope and privacy

The source scanner supports common source and configuration extensions, skips common generated and dependency directories, and limits individual files to 1 MiB and a scan to 5,000 files. The web check permits only literal `127.0.0.1` and `::1` HTTP(S) hosts, performs one GET, does not follow redirects, and does not collect response bodies. The history check reviews a bounded number of recent non-merge commits reachable from `HEAD`; it does not cover every ref. Review recommendations remain unverified until evidence is supplied by a reviewer.

## Project credit

Designed and built by Hassan Ali.
