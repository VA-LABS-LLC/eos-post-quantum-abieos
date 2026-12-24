#pragma once

#include <cstdint>
#include "operators.hpp"
#include "reflection.hpp"
#include "stream.hpp"
#include <string>
#include <variant>
#include <vector>
#include <array>

namespace eosio {

/**
 *  @defgroup public_key Public Key Type
 *  @ingroup core
 *  @ingroup types
 *  @brief Specifies public key type
 */

/**
 *  EOSIO ECC public key data
 *
 *  Fixed size representation of either a K1 or R1 compressed public key

 *  @ingroup public_key
 */
using ecc_public_key = std::array<char, 33>;

/**
 *  EOSIO WebAuthN public key
 *
 *  @ingroup public_key
 */
struct webauthn_public_key {
   /**
    * Enumeration of the various results of a Test of User Presence
    * @see https://w3c.github.io/webauthn/#test-of-user-presence
    */
   enum class user_presence_t : uint8_t { USER_PRESENCE_NONE, USER_PRESENCE_PRESENT, USER_PRESENCE_VERIFIED };

   /**
    * The ECC key material
    */
   ecc_public_key key;

   /**
    * expected result of the test of user presence for a valid signature
    * @see https://w3c.github.io/webauthn/#test-of-user-presence
    */
   user_presence_t user_presence;

   /**
    * the Relying Party Identifier for WebAuthN
    * @see https://w3c.github.io/webauthn/#relying-party-identifier
    */
   std::string rpid;
};
EOSIO_REFLECT(webauthn_public_key, key, user_presence, rpid);
EOSIO_COMPARE(webauthn_public_key);

/**
 *  A post-quantum public key as accounts and producers hold it (prototype): the SHA-256 of the whole public key;
 *  for SLH-DSA-SHA2-128s the key itself, which is 32 bytes.
 *
 *  @ingroup public_key
 */
using pq_public_key = std::array<char, 32>;

// Alcor numbers two key types of its own before the post-quantum ones, so a build reads one kind of chain
#ifdef ABIEOS_ALCOR_KEYS
#define ABIEOS_ALCOR_PUBLIC_KEYS ecc_public_key, std::array<char, 32>, // EM, ED
#define ABIEOS_ALCOR_SIGNATURES ecc_signature, std::array<char, 96>,
#else
#define ABIEOS_ALCOR_PUBLIC_KEYS
#define ABIEOS_ALCOR_SIGNATURES
#endif

/**
 *  EOSIO Public Key
 *
 *  A public key is a variant of
 *   0 : a ECC K1 public key
 *   1 : a ECC R1 public key
 *   2 : a WebAuthN public key (requires the host chain to activate the WEBAUTHN_KEY consensus upgrade)
 *   then, from 3 (Alcor: from 5), the post-quantum types in this order: ML-DSA-65, SLH-DSA-SHA2-128s, FN-DSA-512,
 *   FN-DSA-1024, ML-DSA-44, ML-DSA-87, MAYO-1, MAYO-2
 *
 *  @ingroup public_key
 */
using public_key = std::variant<ecc_public_key, ecc_public_key, webauthn_public_key, ABIEOS_ALCOR_PUBLIC_KEYS
                                pq_public_key, pq_public_key, pq_public_key, pq_public_key, pq_public_key,
                                pq_public_key, pq_public_key, pq_public_key>;

using ecc_private_key = std::array<char, 32>;
using private_key     = std::variant<ecc_private_key, ecc_private_key>;

/**
 *  EOSIO ECC signature data
 *
 *  Fixed size representation of either a K1 or R1 ECC compact signature

 *  @ingroup signature
 */
using ecc_signature = std::array<char, 65>;

struct webauthn_signature {
   /**
    * The ECC signature data
    */
   ecc_signature compact_signature;

   /**
    * The Encoded Authenticator Data returned from WebAuthN ceremony
    * @see https://w3c.github.io/webauthn/#sctn-authenticator-data
    */
   std::vector<std::uint8_t> auth_data;

   /**
    * the JSON encoded Collected Client Data from a WebAuthN ceremony
    * @see https://w3c.github.io/webauthn/#dictdef-collectedclientdata
    */
   std::string client_json;
};

EOSIO_REFLECT(webauthn_signature, compact_signature, auth_data, client_json);
EOSIO_COMPARE(webauthn_signature);

/**
 *  A post-quantum signature (prototype): the whole public key, then the raw signature; Size bytes together, without a
 *  length in front. Kept on the heap, so that the variant below stays small.
 *
 *  @ingroup signature
 */
template <std::size_t KeySize, std::size_t SignatureSize>
struct pq_signature {
   static constexpr std::size_t key_size = KeySize;
   static constexpr std::size_t size     = KeySize + SignatureSize;

   std::vector<char> data = std::vector<char>(size);

   friend bool operator==(const pq_signature& a, const pq_signature& b) { return a.data == b.data; }
   friend bool operator!=(const pq_signature& a, const pq_signature& b) { return a.data != b.data; }
   friend bool operator<(const pq_signature& a, const pq_signature& b) { return a.data < b.data; }
};

template <std::size_t K, std::size_t N, typename S>
void from_bin(pq_signature<K, N>& obj, S& stream) {
   stream.check_available(obj.size);
   obj.data.resize(obj.size);
   stream.read(obj.data.data(), obj.size);
}
template <std::size_t K, std::size_t N, typename S>
void to_bin(const pq_signature<K, N>& obj, S& stream) {
   check(obj.data.size() == obj.size, convert_stream_error(stream_error::array_size_mismatch));
   stream.write(obj.data.data(), obj.size);
}
template <std::size_t K, std::size_t N, typename S>
void to_key(const pq_signature<K, N>& obj, S& stream) {
   stream.write(obj.data.data(), obj.data.size());
}

using signature = std::variant<ecc_signature, ecc_signature, webauthn_signature, ABIEOS_ALCOR_SIGNATURES
                               pq_signature<1952, 3309>, pq_signature<32, 7856>, pq_signature<897, 666>,
                               pq_signature<1793, 1280>, pq_signature<1312, 2420>, pq_signature<2592, 4627>,
                               pq_signature<1456, 464>, pq_signature<2928, 239>>;
#undef ABIEOS_ALCOR_PUBLIC_KEYS
#undef ABIEOS_ALCOR_SIGNATURES

constexpr const char* get_type_name(public_key*) { return "public_key"; }
constexpr const char* get_type_name(private_key*) { return "private_key"; }
constexpr const char* get_type_name(signature*) { return "signature"; }

std::string public_key_to_string(const public_key& obj);
public_key  public_key_from_string(std::string_view s);
std::string private_key_to_string(const private_key& obj);
private_key private_key_from_string(std::string_view s);
std::string signature_to_string(const signature& obj);
signature   signature_from_string(std::string_view s);

template <typename S>
void to_json(const public_key& obj, S& stream) {
   to_json(public_key_to_string(obj), stream);
}
template <typename S>
void from_json(public_key& obj, S& stream) {
   auto s = stream.get_string();
   obj = public_key_from_string(s);
}
template <typename S>
void to_json(const private_key& obj, S& stream) {
   to_json(private_key_to_string(obj), stream);
}
template <typename S>
void from_json(private_key& obj, S& stream) {
   obj = private_key_from_string(stream.get_string());
}
template <typename S>
void to_json(const signature& obj, S& stream) {
   return to_json(signature_to_string(obj), stream);
}
template <typename S>
void from_json(signature& obj, S& stream) {
   obj = signature_from_string(stream.get_string());
}

std::string to_base58(const char* d, size_t s );
std::vector<char> from_base58(const std::string_view& s);

} // namespace eosio
