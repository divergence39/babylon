# 🖥️ Babylon Client

The client of the Babylon zero-knowledge password manager: all cryptography happens here. The packages are set up, but there is no user feature yet.

## 🏗️ Architecture

| Folder | Language | Role |
| --- | --- | --- |
| `core` | Rust | Logic shared by every interface. No input or output, no knowledge of Python. |
| `bridge-python` | Rust (PyO3, maturin) | Exposes the core to Python as `babylon_bridge`. Converts types and errors, holds no logic. |
| `terminal` | Python 3.14 | Terminal interface. |

Dependencies point toward the core: `terminal` → `bridge-python` → `core`. See [ADR-013](../docs/adr/ADR-013-adoption-of-client-stack.md).

## 🚦 Build
Requires:
- [uv](https://docs.astral.sh/uv/), which downloads Python 3.14 if it is missing.
- [rustup](https://rustup.rs/).
- A C linker: the MSVC build tools on Windows, `gcc` and `libc6-dev` on Ubuntu.

From this folder, install the Rust toolchain pinned in `rust-toolchain.toml`:

```sh
rustup install
```

Then, from `terminal/`, create the environment, which also compiles the core and the bridge:

```sh
uv sync --locked
```

## 🧪 Tests

From `terminal/`:

```sh
uv run pytest
```

From this folder:

```sh
uv run --project terminal --no-sync cargo test --workspace --locked
```

## 🔍 Static Analysis

From `terminal/`:

```sh
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run python -m mypy.stubtest babylon_bridge --allowlist stubtest-allowlist.txt
uv lock --check
```

From this folder:

```sh
cargo fmt --all --check
uv run --project terminal --no-sync cargo clippy --workspace --all-targets --locked -- -D warnings
```

## 💡 Good to Know
- **Run Cargo through `uv run` when it compiles the bridge.** PyO3 needs a Python interpreter at build time. `uv run` gives it the one of `terminal/`, on every system. Without it, PyO3 takes the Python on the `PATH`, and the build fails if there is none, or if `cargo test` cannot link to its shared library.
- **No manual rebuild after a Rust change.** `uv run` and `uv sync` rebuild the bridge when the Rust sources change. `--no-sync` skips that step for Cargo commands, so that a compile error is reported by Cargo itself.
- **The type stub is written by hand.** Update `bridge-python/babylon_bridge.pyi` together with the Rust functions. `stubtest` reports missing names and wrong parameters, but not a wrong return type.
