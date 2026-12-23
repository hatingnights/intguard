#include "intguard.hpp"

#include <cassert>
#include <cstdio>
#include <utility>

namespace {

void test_round_trip() {
    intguard::guarded<int> g(42);
    assert(g.get() == 42);
    assert(g.is_tampered() == false);
}

// Simulates an external memory-editor patch: flip a bit directly in the
// guarded<T> object's raw bytes and confirm the corruption is detected.
void test_tamper_detection() {
    intguard::guarded<int> g(42);
    assert(g.is_tampered() == false);

    unsigned char* raw = reinterpret_cast<unsigned char*>(&g);
    raw[sizeof(std::uint64_t)] ^= 0x01u; // flip one bit inside the masked value bytes

    assert(g.is_tampered() == true);
    assert(g.try_get() == std::nullopt);
}

// After tampering is detected, set() must re-key, re-mask and recompute
// the checksum so the guard becomes healthy again.
void test_recovery_after_tamper() {
    intguard::guarded<int> g(42);
    unsigned char* raw = reinterpret_cast<unsigned char*>(&g);
    raw[sizeof(std::uint64_t)] ^= 0x01u;
    assert(g.is_tampered() == true);

    g.set(43);
    assert(g.is_tampered() == false);
    assert(g.get() == 43);
}

// Two instances holding the identical logical value must have different
// raw masked+checksum bytes, proving the key is per-instance and not a
// fixed/shared constant.
void test_per_instance_key_uniqueness() {
    intguard::guarded<int> a(7);
    intguard::guarded<int> b(7);

    assert(a.get() == 7);
    assert(b.get() == 7);

    const unsigned char* raw_a = reinterpret_cast<const unsigned char*>(&a);
    const unsigned char* raw_b = reinterpret_cast<const unsigned char*>(&b);

    bool any_byte_differs = false;
    for (std::size_t i = 0; i < sizeof(intguard::guarded<int>); ++i) {
        if (raw_a[i] != raw_b[i]) {
            any_byte_differs = true;
            break;
        }
    }
    assert(any_byte_differs);
}

// Locks in the documented copy/move semantics:
//  - copy constructs a fresh instance with its own independent key (the
//    raw bytes differ from the source even though the logical value
//    matches);
//  - move transfers ownership and leaves the source in a defined invalid
//    state (is_tampered() == true, try_get() == std::nullopt).
void test_copy_move_semantics() {
    intguard::guarded<int> original(99);

    intguard::guarded<int> copy(original);
    assert(copy.get() == 99);
    assert(original.get() == 99); // copying must not disturb the source

    const unsigned char* raw_orig = reinterpret_cast<const unsigned char*>(&original);
    const unsigned char* raw_copy = reinterpret_cast<const unsigned char*>(&copy);
    bool copy_bytes_differ = false;
    for (std::size_t i = 0; i < sizeof(intguard::guarded<int>); ++i) {
        if (raw_orig[i] != raw_copy[i]) {
            copy_bytes_differ = true;
            break;
        }
    }
    assert(copy_bytes_differ); // re-keyed, not a shared/raw byte copy

    intguard::guarded<int> moved(std::move(copy));
    assert(moved.get() == 99);
    assert(copy.is_tampered() == true);       // moved-from: safe invalid state
    assert(copy.try_get() == std::nullopt);
}

} // namespace

int main() {
    test_round_trip();
    test_tamper_detection();
    test_recovery_after_tamper();
    test_per_instance_key_uniqueness();
    test_copy_move_semantics();
    std::printf("all tests passed\n");
    return 0;
}
