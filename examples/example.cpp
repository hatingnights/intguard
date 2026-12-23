#include "intguard.hpp"

#include <cstdio>

int main() {
    {
        // A license flag protected against a classic external memory-editor patch.
        intguard::guarded<bool> licensed(true);
        std::printf("Licensed: %s\n", licensed.get() ? "yes" : "no");
        std::printf("Tampered: %s\n\n", licensed.is_tampered() ? "yes" : "no");
    }

    {
        // A player score: simulate an external tool overwriting process memory.
        intguard::guarded<int> score(100);
        std::printf("Score: %d\n", score.get());

        unsigned char* raw = reinterpret_cast<unsigned char*>(&score);
        raw[sizeof(std::uint64_t)] ^= 0x01u; // flip a bit, as a memory editor would

        std::printf("Tampered: %s\n", score.is_tampered() ? "yes" : "no");

        if (auto value = score.try_get()) {
            std::printf("Score (after patch): %d\n", *value);
        } else {
            std::printf("Score (after patch): rejected - tampering detected\n");
        }

        score.set(100); // re-establish trust with a fresh key and checksum
        std::printf("Tampered after set(): %s\n\n", score.is_tampered() ? "yes" : "no");
    }

    {
        // Same logical value, two instances: masked bytes differ because the
        // XOR key is derived per instance, not a fixed constant.
        intguard::guarded<int> a(7);
        intguard::guarded<int> b(7);
        std::printf("a.get() = %d, b.get() = %d (per-instance keys, bytes differ)\n",
                    a.get(), b.get());
    }

    return 0;
}
