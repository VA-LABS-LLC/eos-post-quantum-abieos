#include <algorithm>
#include <array>
#include <cstdint>
#include "../include/eosio/crypto.hpp"
#include "../include/eosio/from_bin.hpp"
#include "../include/eosio/from_json.hpp"
#include "../include/eosio/to_bin.hpp"
#include "../include/eosio/to_json.hpp"
#include <string>
#include <string_view>

#include "abieos_ripemd160.hpp"

using namespace eosio;

namespace {

enum key_type : uint8_t {
    k1 = 0,
    r1 = 1,
    wa = 2,
};

// Type names by index, as in fc (signature_prefix); strings are PUB_<name>_..., SIG_<name>_...
constexpr std::string_view type_names[] = {
    "K1", "R1", "WA",
#ifdef ABIEOS_ALCOR_KEYS
    "EM", "ED",
#endif
    "MLDSA65", "SLHDSA128S", "FNDSA512", "FNDSA1024", "MLDSA44", "MLDSA87", "MAYO1", "MAYO2"
};
static_assert(std::size(type_names) == std::variant_size_v<public_key>);
static_assert(std::size(type_names) == std::variant_size_v<signature>);

constexpr char base58_chars[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

constexpr auto create_base58_map() {
    std::array<int8_t, 256> base58_map{{0}};
    for (unsigned i = 0; i < base58_map.size(); ++i)
        base58_map[i] = -1;
    for (unsigned i = 0; i < sizeof(base58_chars); ++i)
        base58_map[base58_chars[i]] = i;
    return base58_map;
}

constexpr auto base58_map = create_base58_map();

// Both directions take several digits at a time (limbs of base 2^32 and 58^5): a post-quantum signature has up to 7,888
// bytes, and the time grows with the square of the length.
constexpr uint64_t base58_limb = 58ull * 58 * 58 * 58 * 58; // < 2^30

template <typename Container>
void base58_to_binary(Container& result, std::string_view s) {
    for (char c : s)
        check(c != 0 && base58_map[static_cast<uint8_t>(c)] >= 0,
            ::eosio::convert_json_error(::eosio::from_json_error::expected_key));
    std::size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1')
        ++zeros;
    s.remove_prefix(zeros);

    std::vector<uint32_t> words; // little endian
    words.reserve(s.size() * 733 / 1000 / 4 + 2);
    std::size_t chunk = s.size() % 5 ? s.size() % 5 : 5;
    for (std::size_t i = 0; i < s.size(); i += chunk, chunk = 5) {
        uint64_t carry = 0, mul = 1;
        for (std::size_t j = 0; j < chunk; ++j) {
            carry = carry * 58 + base58_map[static_cast<uint8_t>(s[i + j])];
            mul *= 58;
        }
        for (auto& w : words) {
            const uint64_t t = uint64_t(w) * mul + carry;
            w     = static_cast<uint32_t>(t);
            carry = t >> 32;
        }
        if (carry)
            words.push_back(static_cast<uint32_t>(carry));
    }

    result.insert(result.end(), zeros, 0);
    bool started = false;
    for (std::size_t i = words.size(); i-- > 0;)
        for (int shift = 24; shift >= 0; shift -= 8) {
            const uint8_t byte = words[i] >> shift;
            started = started || byte;
            if (started)
                result.push_back(byte);
        }
}

template <typename Container>
std::string binary_to_base58(const Container& bin) {
    static_assert(sizeof(*bin.begin()) == 1);
    std::size_t zeros = 0;
    while (zeros < bin.size() && bin[zeros] == 0)
        ++zeros;
    const std::size_t len = bin.size() - zeros;

    std::vector<uint32_t> limbs; // little endian, base 58^5
    limbs.reserve(len * 138 / 100 / 5 + 2);
    std::size_t chunk = len % 4 ? len % 4 : 4;
    for (std::size_t i = zeros; i < bin.size(); i += chunk, chunk = 4) {
        uint64_t carry = 0;
        for (std::size_t j = 0; j < chunk; ++j)
            carry = (carry << 8) | static_cast<uint8_t>(bin[i + j]);
        for (auto& l : limbs) {
            const uint64_t t = (uint64_t(l) << (8 * chunk)) + carry;
            l     = static_cast<uint32_t>(t % base58_limb);
            carry = t / base58_limb;
        }
        for (; carry; carry /= base58_limb)
            limbs.push_back(static_cast<uint32_t>(carry % base58_limb));
    }

    std::string result(zeros, '1');
    bool started = false;
    for (std::size_t i = limbs.size(); i-- > 0;)
        for (uint32_t div = 58 * 58 * 58 * 58; div; div /= 58) {
            const uint32_t digit = limbs[i] / div % 58;
            started = started || digit;
            if (started)
                result.push_back(base58_chars[digit]);
        }
    return result;
}

template <typename... Container>
std::array<unsigned char, 20> digest_suffix_ripemd160(const Container&... data) {
    std::array<unsigned char, 20> digest;
    abieos_ripemd160::ripemd160_state self;
    abieos_ripemd160::ripemd160_init(&self);
    (abieos_ripemd160::ripemd160_update(&self, data.data(), data.size()), ...);
    check( abieos_ripemd160::ripemd160_digest(&self, digest.data()),
        convert_json_error(eosio::from_json_error::invalid_signature) );
    return digest;
}


template <typename Key>
Key string_to_key(std::string_view s, uint8_t type, std::string_view suffix) {
    std::vector<char> whole;
    whole.push_back(type);
    base58_to_binary(whole, s);
    check(whole.size() > 5,
        convert_json_error(eosio::from_json_error::expected_key));
    auto ripe_digest = digest_suffix_ripemd160(std::string_view(whole.data() + 1, whole.size() - 5), suffix);
    check(memcmp(ripe_digest.data(), whole.data() + whole.size() - 4, 4)==0,
        convert_json_error(from_json_error::expected_key));
    whole.erase(whole.end() - 4, whole.end());
    return convert_from_bin<Key>(whole);
}

template <typename Key>
std::string key_to_string(const Key& key, std::string_view suffix, const std::string& prefix) {
    auto whole = convert_to_bin(key);
    auto ripe_digest = digest_suffix_ripemd160(std::string_view(whole.data() + 1, whole.size() - 1), suffix);
    whole.insert(whole.end(), ripe_digest.data(), ripe_digest.data() + 4);
    return prefix + binary_to_base58(std::string_view(whole.data() + 1, whole.size() - 1));
}

// PUB_<name>_ and SIG_<name>_ strings
template <typename Key>
std::string typed_to_string(const Key& key, const char* kind) {
    const std::string name(type_names[key.index()]);
    return key_to_string(key, name, kind + name + "_");
}

template <typename Key>
Key typed_from_string(std::string_view s, std::string_view kind, from_json_error error) {
    if (s.substr(0, kind.size()) == kind)
        for (std::size_t i = 0; i < std::size(type_names); ++i) {
            const auto rest = s.substr(kind.size());
            if (rest.size() > type_names[i].size() && rest.substr(0, type_names[i].size()) == type_names[i] && rest[type_names[i].size()] == '_')
                return string_to_key<Key>(rest.substr(type_names[i].size() + 1), i, type_names[i]);
        }
    check(false, convert_json_error(error));
    __builtin_unreachable();
}
} // namespace

std::string eosio::public_key_to_string(const public_key& key) {
    return typed_to_string(key, "PUB_");
}

public_key eosio::public_key_from_string(std::string_view s) {
    if (s.substr(0, 3) == "EOS")
        return string_to_key<public_key>(s.substr(3), key_type::k1, "");
    return typed_from_string<public_key>(s, "PUB_", from_json_error::expected_public_key);
}

std::string eosio::private_key_to_string(const private_key& private_key) {
    if (private_key.index() == key_type::k1)
        return key_to_string(private_key, "K1", "PVT_K1_");
    else if (private_key.index() == key_type::r1)
        return key_to_string(private_key, "R1", "PVT_R1_");
    else {
       check(false, convert_json_error(from_json_error::expected_private_key));
       __builtin_unreachable();
    }
}

private_key eosio::private_key_from_string(std::string_view s) {
    if (s.substr(0, 7) == "PVT_K1_")
        return string_to_key<private_key>(s.substr(7), key_type::k1, "K1");
    else if (s.substr(0, 7) == "PVT_R1_")
        return string_to_key<private_key>(s.substr(7), key_type::r1, "R1");
    else if (s.substr(0, 4) == "PVT_") {
       check(false, convert_json_error(from_json_error::expected_private_key));
       __builtin_unreachable();
    } else {
        std::vector<char> whole;
        base58_to_binary(whole, s);
        check(whole.size() >= 5, convert_json_error(from_json_error::expected_private_key));
        whole[0] = key_type::k1;
        whole.erase(whole.end() - 4, whole.end());
        return convert_from_bin<private_key>(whole);
    }
}

std::string eosio::signature_to_string(const eosio::signature& signature) {
    return typed_to_string(signature, "SIG_");
}

signature eosio::signature_from_string(std::string_view s) {
    return typed_from_string<signature>(s, "SIG_", from_json_error::expected_signature);
}

namespace eosio {
    std::string to_base58(const char* d, size_t s ) {
        return binary_to_base58( std::string_view(d,s) );
    }

    std::vector<char> from_base58(const std::string_view& s) {
        std::vector<char> ret;
        base58_to_binary(ret, s);
        return ret;
    }
}
