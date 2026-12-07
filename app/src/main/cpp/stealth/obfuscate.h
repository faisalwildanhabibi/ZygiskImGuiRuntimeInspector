#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace stealth {

template <std::size_t N, uint8_t Key>
class ObfuscatedString {
public:
    constexpr ObfuscatedString(const char (&str)[N]) : data_{} {
        for (std::size_t i = 0; i < N; ++i) {
            data_[i] = static_cast<char>(str[i] ^ static_cast<char>(Key + (i & 0x1F)));
        }
    }

    const char *decrypt() const {
        if (!decrypted_) {
            for (std::size_t i = 0; i < N; ++i) {
                plain_[i] = static_cast<char>(data_[i] ^ static_cast<char>(Key + (i & 0x1F)));
            }
            decrypted_ = true;
        }
        return plain_.data();
    }

private:
    std::array<char, N> data_;
    mutable std::array<char, N> plain_{};
    mutable bool decrypted_ = false;
};

} // namespace stealth

#define OBF_KEY() (static_cast<uint8_t>((__LINE__ * 37 + __TIME__[7] * 13) & 0xFF) | 0x5A)
#define OBF(str) ([]() -> const char * { \
    static constexpr stealth::ObfuscatedString<sizeof(str), OBF_KEY()> obf(str); \
    return obf.decrypt(); \
}())
