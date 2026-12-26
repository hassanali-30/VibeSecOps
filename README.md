# VibeSecOps

VibeSecOps is a local application security review tool written in Rust. The command-line tools, scanner, local HTTP service, and browser interface are implemented in Rust. The service renders the interface locally and handles scans, uploads, recommendations, and safe-copy downloads.

The source review uses bounded static checks and does not run the target application. Findings are review signals, not proof of exploitability. A clean scan does not verify runtime behavior or manual controls.

## Requirements

Install the Rust toolchain with `rustup` and make sure `cargo` is on your PATH. Only the Rust toolchain is needed to run VibeSecOps. Python files under `examples/sample_app` are sample inputs for demonstrating scans against Python projects.

## Start the interface

From the repository folder:

```sh
cargo run -- gui
```

Open `http://127.0.0.1:8765`. The interface and review service bind to loopback. Folder paths are scanned on this computer. Selected files can be reviewed or used to create a separate ZIP with supported safe corrections; the original files are not changed.

## CLI examples

```sh
cargo run -- source examples/sample_app
cargo run -- web http://127.0.0.1:8766/secure
cargo run -- recommendations examples/sample_app
cargo run -- recommendations examples/sample_app --history
```

To try the local website check, start `cargo run --example demo_web`, then run the `web` command above in another terminal. The `/insecure` route intentionally omits response headers so the review can show findings.

Reports are JSON by default. Source, web, and history commands also support `--format sarif`; `--output FILE` refuses to overwrite an existing path. `--fail-on` accepts `info`, `low`, `medium`, `high`, or `none`.

## Build and check

```sh
cargo test
cargo build --release
```

## Scope and privacy

The source scanner supports common source and configuration extensions, skips common generated and dependency directories, and limits individual files to 1 MiB and a scan to 5,000 files. The website check permits only literal `127.0.0.1` and `::1` HTTP(S) hosts, performs one GET, does not follow redirects, and does not collect response bodies. The history check reviews a bounded number of recent non-merge commits reachable from `HEAD`; it does not cover every ref. Review recommendations remain unverified until evidence is supplied by a reviewer.

## Project credit

Designed and created by Hassan Ali.
