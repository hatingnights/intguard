#pragma once

// intguard - tamper-evident guarded value wrapper for C++17/20/23.
// See README.md for usage and the documented security scope/limitations.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <random>
#include <stdexcept>
#include <type_traits>

namespace intguard {

// Thrown by guarded<T>::get() when the stored bytes no longer match the
// recorded checksum, i.e. something outside this object modified its
// memory since it was last set.
class tamper_detected : public std::runtime_error {
public:
    tamper_detected() : std::runtime_error("intguard: tamper detected") {}
};

namespace detail {

inline std::atomic<std::uint64_t>& instance_counter() {
    static std::atomic<std::uint64_t> counter{0};
    return counter;
}

inline std::uint64_t fnv1a(const unsigned char* data, std::size_t len) noexcept {
    std::uint64_t hash = 1469598103934665603ULL; // FNV offset basis
    for (std::size_t i = 0; i < len; ++i) {
        hash ^= data[i];
        hash *= 1099511628211ULL; // FNV prime
    }
    return hash;
}

// Derives a per-instance key by mixing the object's address, a monotonic
// counter, a high-resolution clock sample, and std::random_device entropy.
// Two instances constructed back-to-back get different keys even when
// holding the same logical value.
inline std::uint64_t derive_key(const void* instance_addr) noexcept {
    const std::uint64_t counter = instance_counter().fetch_add(1, std::memory_order_relaxed);
    const auto clock_val = static_cast<std::uint64_t>(
        std::chrono::high_resolution_clock::now().time_since_epoch().count());
    const auto addr_val = reinterpret_cast<std::uint64_t>(instance_addr);

    std::uint64_t rd_val = 0;
    try {
        std::random_device rd;
        rd_val = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
    } catch (...) {
        // std::random_device is allowed to throw if no entropy source is
        // available; fall back to the other (still per-instance) sources.
        rd_val = 0;
    }

    unsigned char buf[32];
    std::memcpy(buf, &addr_val, 8);
    std::memcpy(buf + 8, &counter, 8);
    std::memcpy(buf + 16, &clock_val, 8);
    std::memcpy(buf + 24, &rd_val, 8);
    return fnv1a(buf, sizeof(buf));
}

} // namespace detail

// guarded<T> stores a small trivially-copyable value XOR-masked with a
// per-instance key, alongside an independent checksum of the masked bytes.
// It raises the bar against a classic external memory editor patching this
// object's bytes directly in the running process: any single-byte flip in
// the masked value (or the key) changes the recomputed checksum and is
// reported by is_tampered() / try_get() / get().
//
// This is NOT a cryptographic primitive. XOR masking with a key that lives
// in the same process memory as the masked value does not stop an attacker
// who can read arbitrary process memory, single-step the program, or who
// has your source code. It only raises the cost of a naive "scan memory,
// find a byte pattern, overwrite it" attack. Do not use this to protect
// secrets such as passwords or cryptographic keys - use it for values like
// a license flag, a game score, or a health value where the goal is
// detecting tampering, not keeping the value confidential.
template <typename T>
class guarded {
    static_assert(std::is_trivially_copyable_v<T>,
        "intguard::guarded<T> requires T to be trivially copyable "
        "(e.g. int, float, bool, enum, or a small POD struct)");

    struct storage {
        unsigned char bytes[sizeof(T)];
    };

public:
    explicit guarded(T initial_value) noexcept {
        zero_all();
        key_ = detail::derive_key(this);
        store(initial_value);
    }

    // Copying constructs a fresh instance with a brand-new, independent
    // key (re-keying on copy); the mask itself is never shared or copied
    // verbatim. If the source is currently tampered, the copy is created
    // in the same invalid state rather than silently copying bad data.
    guarded(const guarded& other) noexcept {
        zero_all();
        key_ = detail::derive_key(this);
        T value{};
        if (other.validate_and_extract(value)) {
            store(value);
        } else {
            invalidate();
        }
    }

    guarded& operator=(const guarded& other) noexcept {
        if (this == &other) return *this;
        key_ = detail::derive_key(this);
        T value{};
        if (other.validate_and_extract(value)) {
            store(value);
        } else {
            invalidate();
        }
        return *this;
    }

    // Moving transfers ownership of the already-masked bytes, key and
    // checksum as-is (no re-masking needed, the key moves with the data).
    // The moved-from object is left in a safe, defined invalid state:
    // is_tampered() == true, get() throws, try_get() == std::nullopt.
    guarded(guarded&& other) noexcept {
        zero_all();
        key_ = other.key_;
        masked_ = other.masked_;
        checksum_ = other.checksum_;
        valid_ = other.valid_;
        other.invalidate();
    }

    guarded& operator=(guarded&& other) noexcept {
        if (this == &other) return *this;
        key_ = other.key_;
        masked_ = other.masked_;
        checksum_ = other.checksum_;
        valid_ = other.valid_;
        other.invalidate();
        return *this;
    }

    // Returns the current value if the stored bytes are consistent with
    // the stored checksum, otherwise throws tamper_detected.
    T get() const {
        T value{};
        if (!validate_and_extract(value)) {
            throw tamper_detected();
        }
        return value;
    }

    // Never throws: returns std::nullopt if tampering is detected.
    std::optional<T> try_get() const noexcept {
        T value{};
        if (!validate_and_extract(value)) {
            return std::nullopt;
        }
        return value;
    }

    // Live check: recomputes the checksum over the current bytes every
    // call. Never caches a stale verdict.
    bool is_tampered() const noexcept {
        if (!valid_) return true;
        return compute_checksum() != checksum_;
    }

    // Re-masks with a freshly re-derived key and recomputes the checksum,
    // clearing any previously detected tampered state.
    void set(T value) noexcept {
        key_ = detail::derive_key(this);
        store(value);
    }

private:
    void store(const T& value) noexcept {
        storage raw;
        std::memcpy(raw.bytes, &value, sizeof(T));
        apply_mask(raw);
        masked_ = raw;
        checksum_ = compute_checksum();
        valid_ = true;
    }

    void apply_mask(storage& raw) const noexcept {
        const auto* key_bytes = reinterpret_cast<const unsigned char*>(&key_);
        for (std::size_t i = 0; i < sizeof(T); ++i) {
            raw.bytes[i] ^= key_bytes[i % sizeof(key_)];
        }
    }

    std::uint64_t compute_checksum() const noexcept {
        unsigned char buf[sizeof(T) + sizeof(key_)];
        std::memcpy(buf, masked_.bytes, sizeof(T));
        std::memcpy(buf + sizeof(T), &key_, sizeof(key_));
        return detail::fnv1a(buf, sizeof(buf));
    }

    bool validate_and_extract(T& out) const noexcept {
        if (!valid_) return false;
        if (compute_checksum() != checksum_) return false;
        storage raw = masked_;
        apply_mask(raw); // XOR is its own inverse
        std::memcpy(&out, raw.bytes, sizeof(T));
        return true;
    }

    // Zeroes the entire object representation, including compiler-inserted
    // padding between members, so that two instances in the same logical
    // state are byte-for-byte comparable (no indeterminate padding noise).
    void zero_all() noexcept { std::memset(static_cast<void*>(this), 0, sizeof(*this)); }

    void invalidate() noexcept { zero_all(); }

    std::uint64_t key_ = 0;
    storage masked_{};
    std::uint64_t checksum_ = 0;
    bool valid_ = false;
};

} // namespace intguard
