#include <emp-tool/runtime/crypto/aes256_ctr.hpp>
#include <openssl/evp.h>
#include <array>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace emp;

int main() {
    std::array<unsigned char, 32> key;
    for (unsigned i = 0; i < key.size(); ++i) key[i] = i;
    const unsigned char plaintext[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    const unsigned char ciphertext[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
    AES256CTR aes(key.data());
    block kat;
    std::memcpy(&kat, plaintext, 16);
    aes.encrypt_blocks(&kat, 1);
    expecting(std::memcmp(&kat, ciphertext, 16) == 0, "AES-256 known answer failed");
    for (int n : {1, 2, 7, 8, 9, 17, 4096, 4101}) {
        for (uint64_t domain : {UINT64_C(0), UINT64_C(0x4645525245540000),
                               UINT64_C(0x4645525245540001),
                               UINT64_C(0x504c414e45000000)}) {
            std::vector<block> got(n), expected(n);
            aes.fill(got.data(), n, domain);
            auto *bytes = reinterpret_cast<unsigned char *>(expected.data());
            for (int i = 0; i < n; ++i)
                for (int j = 0; j < 8; ++j) {
                    bytes[16 * i + j] = uint64_t(i) >> (8 * j);
                    bytes[16 * i + 8 + j] = domain >> (8 * j);
                }
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            expecting(ctx != nullptr, "reference allocation failed");
            expecting(EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr,
                                        key.data(), nullptr) == 1 &&
                      EVP_CIPHER_CTX_set_padding(ctx, 0) == 1, "reference setup failed");
            int written = 0;
            expecting(EVP_EncryptUpdate(ctx, bytes, &written, bytes, 16 * n) == 1 &&
                      written == 16 * n, "reference encryption failed");
            unsigned char tail[16];
            expecting(EVP_EncryptFinal_ex(ctx, tail, &written) == 1 && written == 0,
                      "reference final failed");
            EVP_CIPHER_CTX_free(ctx);
            expecting(cmpBlock(got.data(), expected.data(), n), "AES-256 counter mismatch");
        }
    }
    std::puts("AES-256 known answer and counter tests passed");
}
