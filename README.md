<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=28&duration=3500&pause=1200&color=F97316&center=true&vCenter=true&width=700&lines=intguard.;Tamper-Evident+Guarded+Values.;Single-Header+C%2B%2B17%2F20%2F23." />

<p>
  <a href="https://github.com/hatingnights/intguard/actions/workflows/ci.yml">
    <img src="https://github.com/hatingnights/intguard/actions/workflows/ci.yml/badge.svg" />
  </a>
  <img src="https://img.shields.io/badge/C%2B%2B-17%20%7C%2020%20%7C%2023-F97316?style=flat-square&logo=cplusplus&logoColor=white" />
  <img src="https://img.shields.io/badge/Header--Only-Single%20File-181818?style=flat-square" />
  <img src="https://img.shields.io/badge/License-MIT-5865F2?style=flat-square" />
  <a href="https://github.com/hatingnights">
    <img src="https://img.shields.io/badge/Author-hatingnights-181818?style=flat-square&logo=github" />
  </a>
</p>

</div>

<br />

## Overview

**intguard** is a lightweight, single-header C++17/20/23 library for **tamper-evident in-memory values**.

It wraps a small, trivially-copyable value (an `int`, `float`, `bool`, enum, or small POD struct) behind a per-instance XOR mask and an independent checksum, so that a classic external memory-editor patch — the "Cheat Engine"-style attack of scanning a running process for a known value and overwriting it — leaves detectable evidence instead of silently succeeding.

> **Security Notice**: `intguard` raises the bar against casual memory-editor tampering of your program's own runtime values. It is **not** a cryptographic MAC and does **not** protect against an attacker with kernel-level access, a debugger attached to your process, or your source/binary itself. Use it as one layer of defense for values you want to protect from simple external patching — a license flag, a game score, a health value — not as your only protection, and never for passwords or cryptographic keys.

<br />

## Features

<table>
<tr>
<td width="50%" valign="top">

**01 / Per-Instance Masking**

No fixed, shared XOR constant.

- Key derived from instance address, a monotonic counter, a clock sample, and `std::random_device`
- Two instances holding the same value have different raw bytes
- Scanning memory for one pattern doesn't reveal every guarded value

</td>
<td width="50%" valign="top">

**02 / Live Tamper Detection**

An independent FNV-1a checksum over the masked bytes.

- `is_tampered()` re-validates on every call, never caches a stale flag
- `try_get()` never throws; returns `std::nullopt` on tampering
- `get()` throws `intguard::tamper_detected` on tampering

</td>
</tr>
<tr>
<td width="50%" valign="top">

**03 / Documented Copy/Move**

No surprises around ownership.

- Copying re-keys: a fresh, independent mask, never a shared one
- Moving transfers ownership; the moved-from object is left tampered-safe
- `set()` re-keys and clears any previously detected tampered state

</td>
<td width="50%" valign="top">

**04 / Modern C++ & Tested**

Zero external dependencies, drop-in single header.

- C++17, C++20, and C++23 compatible
- `static_assert`-enforced trivially-copyable constraint
- CMake + CTest, verified with real byte-level tamper simulation, CI across Linux/Windows/macOS

</td>
</tr>
</table>
<br />

## Quick Start

Copy [include/intguard.hpp](include/intguard.hpp) into your project and include it:

```cpp
#include "intguard.hpp"
#include <cstdio>

int main() {
    intguard::guarded<int> score(100);

    std::printf("%d\n", score.get());          // 100
    std::printf("%d\n", score.is_tampered());   // 0 (false)

    // ... later, if an external tool patches score's raw bytes ...
    if (auto value = score.try_get()) {
        std::printf("score is %d\n", *value);
    } else {
        std::printf("tampering detected, rejecting value\n");
    }
}
```

<br />

## Showcase

<div align="center">
<img src="docs/images/demo.svg" alt="intguard example output: tamper detected and rejected, then recovered with set()" width="582" />
</div>

<br />

## API Reference

| Method | Description |
| :--- | :--- |
| `guarded(T initial_value)` | Constructs a guard, masking the value with a freshly derived per-instance key and recording its checksum. |
| `get()` | Validates the checksum and returns the unmasked value; throws `intguard::tamper_detected` if the stored bytes were modified externally. |
| `try_get()` | Never throws; returns `std::optional<T>` — `std::nullopt` if tampering is detected, otherwise the value. |
| `is_tampered()` | Live re-check of the current raw bytes against the stored checksum; never caches a stale result. |
| `set(T value)` | Re-masks with a freshly re-derived key, recomputes the checksum, and clears any previously detected tampered state. |

<br />

## Building & Testing

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build --output-on-failure -C Release
```

<br />

---

<div align="center">

### Built for clean, modern C++.

<a href="https://github.com/hatingnights">GitHub</a> ·
<a href="https://discord.com/users/459272143528525834">Discord</a> ·
<a href="https://ragestudios.it/">Rage Studios</a>

<br /><br />

<sub>Designed & developed by hatingnights · Rage Studios · MIT License</sub>

</div>
