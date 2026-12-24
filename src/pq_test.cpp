// Post-quantum public keys and signatures: text and binary forms against strings made by another implementation
// (eos-post-quantum-wallet). Every line of the file: type name, public key string, hex of its 32 bytes, signature string, hex of it.
#include <chrono>
#include <eosio/abi.hpp>
#include <eosio/crypto.hpp>
#include <eosio/from_bin.hpp>
#include <eosio/to_bin.hpp>
#include <eosio/to_key.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace eosio;

static int failed = 0, passed = 0;
static void expect(bool ok, const std::string& what) {
   ok ? ++passed : ++failed;
   if (!ok)
      std::cerr << "FAILED: " << what << "\n";
}
template <typename F>
static bool throws(F f) {
   try { f(); } catch (const std::exception&) { return true; }
   return false;
}
static std::vector<char> unhex(const std::string& s) {
   std::vector<char> r;
   for (size_t i = 0; i + 1 < s.size(); i += 2) r.push_back(static_cast<char>(std::stoi(s.substr(i, 2), nullptr, 16)));
   return r;
}

template <typename T, typename ToString, typename FromString>
static void check_one(const std::string& type, size_t index, const std::string& text, std::vector<char> body, ToString to_string, FromString from_string) {
   const T value = from_string(text);
   expect(value.index() == index, type + " index");
   std::vector<char> bin = body;
   bin.insert(bin.begin(), static_cast<char>(index));
   expect(convert_to_bin(value) == bin, type + " binary form");
   expect(convert_from_bin<T>(bin) == value, type + " read back");
   expect(to_string(value) == text, type + " text");
   expect(convert_to_key(value).size() == bin.size(), type + " table key");
   bin.pop_back();
   expect(throws([&] { convert_from_bin<T>(bin); }), type + " one byte short");
   std::string bad = text;
   bad[bad.size() / 2] = bad[bad.size() / 2] == '2' ? '3' : '2';
   expect(throws([&] { from_string(bad); }), type + " altered text");
   expect(throws([&] { from_string(text.substr(0, text.size() - 1)); }), type + " shortened text");

   // through an ABI, as a reader of state history uses it
   abi_def def;
   def.version = "eosio::abi/1.1";
   abi a;
   convert(def, a);
   const auto* t = a.get_type(std::is_same_v<T, public_key> ? "public_key" : "signature");
   const auto  full = convert_to_bin(value);
   input_stream in(full);
   expect(t->bin_to_json(in) == '"' + text + '"', type + " ABI to JSON");
   expect(t->json_to_bin('"' + text + '"') == full, type + " ABI from JSON");
}

int main(int argc, char** argv) {
   std::ifstream in(argc > 1 ? argv[1] : "test/pq_keys.txt");
   std::string   line;
   size_t        index = std::variant_size_v<public_key> - 8, types = 0;
   while (std::getline(in, line)) {
      std::istringstream words(line);
      std::string type, pub, pub_hex, sig, sig_hex;
      words >> type >> pub >> pub_hex >> sig >> sig_hex;
      check_one<public_key>(type + " key", index, pub, unhex(pub_hex), public_key_to_string, public_key_from_string);
      const auto start = std::chrono::steady_clock::now();
      check_one<signature>(type + " signature", index, sig, unhex(sig_hex), signature_to_string, signature_from_string);
      const std::chrono::duration<double, std::milli> ms = std::chrono::steady_clock::now() - start;
      std::cout << type << ": " << sig_hex.size() / 2 << " bytes, " << ms.count() << " ms for all conversions\n";
      ++index, ++types;
   }
   expect(types == 8, "eight types in the file");
   expect(throws([] { signature_from_string("SIG_FNDSA512"); }), "a name without data");
   expect(throws([] { signature_from_string("SIG_FOO_1111"); }), "an unknown type");
   expect(throws([] { public_key_from_string("PUB_MLDSA65_"); }), "no data");
   std::cout << passed << " passed, " << failed << " failed\n";
   return failed ? 1 : 0;
}
