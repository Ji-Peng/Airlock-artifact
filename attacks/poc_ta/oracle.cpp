// Decapsulation service for the w-shift experiment on a semi-honest threshold
// ML-KEM-768 prototype. Links against the prototype's patched library.
//
// The process plays the trusted dealer and all parties of the prototype's
// in-process simulator. It generates a key with the prototype's dealer,
// prints the public key and then answers one request per input line:
//
//   D <party> <coefficient> <offset> <ciphertext hex>
//       Runs threshold decapsulation and key reconstruction. For party >= 1
//       that party adds <offset> to its share of coefficient <coefficient>
//       of w (through the TMLKEM_W_SHIFT hook); party 0 runs it honestly.
//       Answer: K <key hex>
//   CHECK <hex of the 12-bit encoding of the secret vector in NTT form>
//       Compares a candidate secret with the dealer's key. Answer: MATCH 0|1
//   REVEAL
//       Only with --allow-reveal (self-tests): prints the dealer's secret.
//
// The secret key never leaves this process unless --allow-reveal is given.

#include "scheme_a_768.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {

using scheme_a_768::Bytes;

Bytes from_hex(const std::string& text) {
    if (text.size() % 2 != 0) {
        throw std::invalid_argument("odd hex length");
    }
    Bytes out(text.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(
            std::stoi(text.substr(2 * i, 2), nullptr, 16));
    }
    return out;
}

Bytes seeded_bytes(std::mt19937& rng, std::size_t count) {
    Bytes out(count);
    for (auto& byte : out) {
        byte = static_cast<std::uint8_t>(rng() & 0xFF);
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    int parties = 2;
    int threshold = 2;
    std::uint32_t seed = 1;
    bool allow_reveal = false;
    for (int i = 1; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--parties" && i + 1 < argc) {
            parties = std::atoi(argv[++i]);
        } else if (option == "--threshold" && i + 1 < argc) {
            threshold = std::atoi(argv[++i]);
        } else if (option == "--seed" && i + 1 < argc) {
            seed = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (option == "--allow-reveal") {
            allow_reveal = true;
        } else {
            std::cerr << "usage: " << argv[0]
                      << " [--parties N] [--threshold T] [--seed S]"
                         " [--allow-reveal]\n";
            return 2;
        }
    }

    try {
        std::mt19937 rng(seed);
        const Bytes d = seeded_bytes(rng, 32);
        const Bytes z = seeded_bytes(rng, 32);
        // Default active set: parties 1..threshold.
        scheme_a_768::Engine engine(parties, threshold, {}, seed ^ 0x5EEDu);
        auto generated = scheme_a_768::threshold_keygen(engine, d, z);
        scheme_a_768::ThresholdKey& key = generated.threshold_key;
        const Bytes& dk = generated.ordinary_keypair.dk;
        const Bytes secret(dk.begin(), dk.begin() + 384 * scheme_a_768::K);

        std::cout << "EK " << scheme_a_768::hex(key.ek) << std::endl;

        std::string line;
        while (std::getline(std::cin, line)) {
            std::istringstream in(line);
            std::string command;
            in >> command;
            if (command == "D") {
                int party = 0;
                int coefficient = 0;
                int offset = 0;
                std::string ciphertext_hex;
                in >> party >> coefficient >> offset >> ciphertext_hex;
                if (!in) {
                    throw std::invalid_argument("malformed D request");
                }
                if (party == 0) {
                    unsetenv("TMLKEM_W_SHIFT");
                } else {
                    const std::string spec =
                        std::to_string(party) + ":" +
                        std::to_string(coefficient) + ":" +
                        std::to_string(offset);
                    setenv("TMLKEM_W_SHIFT", spec.c_str(), 1);
                }
                const auto shared_key = scheme_a_768::threshold_decaps(
                    key, from_hex(ciphertext_hex));
                unsetenv("TMLKEM_W_SHIFT");
                std::cout << "K "
                          << scheme_a_768::hex(scheme_a_768::reconstruct_key(
                                 engine, shared_key))
                          << std::endl;
            } else if (command == "CHECK") {
                std::string candidate_hex;
                in >> candidate_hex;
                std::cout << "MATCH "
                          << (from_hex(candidate_hex) == secret ? 1 : 0)
                          << std::endl;
            } else if (command == "REVEAL" && allow_reveal) {
                std::cout << "S " << scheme_a_768::hex(secret) << std::endl;
            } else if (command == "QUIT") {
                break;
            } else {
                throw std::invalid_argument("unknown request");
            }
        }
    } catch (const std::exception& error) {
        std::cerr << "oracle error: " << error.what() << "\n";
        return 1;
    }
    return 0;
}
