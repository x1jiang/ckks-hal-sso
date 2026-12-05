#pragma once

// ============================================================================
// Hardened HAL (CF13) Homomorphic MAC over OpenFHE CKKSRNS DCRTPoly Ciphertexts
//
// Cross-platform (macOS CommonCrypto + arc4random_buf; Linux OpenSSL 3).
// Derived from [CF13] (Catalano & Fiore, EUROCRYPT 2013) as implemented in
// imdea-software/homomorphic-authentication-library (MIT), hardened with:
//   1. OS CSPRNG + strict `< q` unbiased rejection sampling.
//   2. Audited HMAC-SHA256 + AES-256-CTR PRF with length-prefixed domain
//      separation and 128-bit wide modular reduction (bias < 2^-68).
//   3. RAII zeroization of derived keys, keystreams, and HalSecretKey material.
//   4. Full bounds validation + constant-time verification across all RNS
//      limbs, t=3 parallel keys (>= 147-bit PQ soundness), Y-degrees, and slots.
// ============================================================================

#if defined(__APPLE__)
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <stdlib.h>
#else
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "openfhe.h"

namespace hal_ckks {

using lbcrypto::Ciphertext;
using lbcrypto::DCRTPoly;

constexpr size_t kParallelReps = 3;  // t = 3 parallel keys => >= 128-bit PQ soundness
constexpr size_t kPrfKeyBytes = 32;  // 256-bit PRF key

inline void secure_zero(void* ptr, size_t len) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

struct ZeroGuard {
    void* ptr;
    size_t len;
    ~ZeroGuard() { secure_zero(ptr, len); }
};

inline void os_random_bytes(void* dst, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(dst, len);
#else
    if (RAND_bytes(static_cast<unsigned char*>(dst), static_cast<int>(len)) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
#endif
}

inline uint64_t add_mod(uint64_t a, uint64_t b, uint64_t mod) noexcept {
    unsigned __int128 s = static_cast<unsigned __int128>(a) + static_cast<unsigned __int128>(b);
    return static_cast<uint64_t>(s % mod);
}

inline uint64_t sub_mod(uint64_t a, uint64_t b, uint64_t mod) noexcept {
    return (a >= b) ? (a - b) : (mod - (b - a));
}

inline uint64_t mul_mod(uint64_t a, uint64_t b, uint64_t mod) noexcept {
    unsigned __int128 p = static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b);
    return static_cast<uint64_t>(p % mod);
}

inline uint64_t pow_mod(uint64_t base, uint64_t exp, uint64_t mod) noexcept {
    uint64_t res = 1;
    uint64_t b = base % mod;
    while (exp > 0) {
        if (exp & 1ULL) {
            res = mul_mod(res, b, mod);
        }
        b = mul_mod(b, b, mod);
        exp >>= 1ULL;
    }
    return res;
}

inline uint64_t inv_mod_prime(uint64_t a, uint64_t prime) {
    if (a == 0) {
        throw std::runtime_error("Cannot invert 0 modulo prime");
    }
    return pow_mod(a, prime - 2, prime);
}

// OS CSPRNG + strict `< q` unbiased rejection sampling
inline uint64_t random_nonzero_mod(uint64_t prime) {
    if (prime <= 2) {
        throw std::runtime_error("Prime modulus too small");
    }
    int bits = 0;
    uint64_t tmp = prime - 1;
    while (tmp > 0) {
        ++bits;
        tmp >>= 1;
    }
    const uint64_t mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    uint64_t val = 0;
    do {
        os_random_bytes(&val, sizeof(val));
        val &= mask;
    } while (val == 0 || val >= prime);
    return val;
}

inline void append_lp_field(std::vector<uint8_t>& buf, const void* data, size_t len) {
    uint64_t n = static_cast<uint64_t>(len);
    for (int shift = 56; shift >= 0; shift -= 8) {
        buf.push_back(static_cast<uint8_t>((n >> shift) & 0xFFU));
    }
    const uint8_t* p = static_cast<const uint8_t*>(data);
    buf.insert(buf.end(), p, p + len);
}

// Audited HMAC-SHA256 + AES-256-CTR PRF with length-prefixed framing & RAII scrubbing
inline void derive_prf_stream_mod(const std::array<uint8_t, kPrfKeyBytes>& master_key,
                                  const std::string& dataset_id,
                                  const std::string& label,
                                  size_t limb_idx,
                                  size_t rep_idx,
                                  uint64_t prime,
                                  size_t num_slots,
                                  std::vector<uint64_t>& out_r0,
                                  std::vector<uint64_t>& out_r1) {
    // Unambiguous length-prefixed domain separation (no delimiter collision)
    std::vector<uint8_t> info;
    info.reserve(64 + dataset_id.size() + label.size());
    const std::string domain = "HAL-CF13-CKKS-v1";
    append_lp_field(info, domain.data(), domain.size());
    append_lp_field(info, dataset_id.data(), dataset_id.size());
    append_lp_field(info, label.data(), label.size());
    std::string limb_s = std::to_string(limb_idx);
    std::string rep_s = std::to_string(rep_idx);
    append_lp_field(info, limb_s.data(), limb_s.size());
    append_lp_field(info, rep_s.data(), rep_s.size());

    uint8_t derived_key[32] = {0};
    ZeroGuard key_guard{derived_key, sizeof(derived_key)};

    const size_t total_scalars = 2 * num_slots;
    const size_t total_bytes = total_scalars * 16;
    std::vector<uint8_t> zeros(total_bytes, 0);
    std::vector<uint8_t> stream(total_bytes, 0);
    ZeroGuard stream_guard{stream.data(), stream.size()};

    uint8_t iv[16] = {0};

#if defined(__APPLE__)
    CCHmac(kCCHmacAlgSHA256,
           master_key.data(),
           master_key.size(),
           info.data(),
           info.size(),
           derived_key);

    CCCryptorRef cryptor = nullptr;
    struct CryptorGuard {
        CCCryptorRef ref = nullptr;
        ~CryptorGuard() {
            if (ref) CCCryptorRelease(ref);
        }
    } cguard;

    CCCryptorStatus st = CCCryptorCreateWithMode(
        kCCEncrypt,
        kCCModeCTR,
        kCCAlgorithmAES,
        ccNoPadding,
        iv,
        derived_key,
        sizeof(derived_key),
        nullptr,
        0,
        0,
        kCCModeOptionCTR_BE,
        &cryptor);
    cguard.ref = cryptor;
    if (st != kCCSuccess || cryptor == nullptr) {
        throw std::runtime_error("CommonCrypto AES-256-CTR init failed");
    }

    size_t moved = 0;
    st = CCCryptorUpdate(cryptor, zeros.data(), total_bytes, stream.data(), total_bytes, &moved);
    if (st != kCCSuccess || moved != total_bytes) {
        throw std::runtime_error("CommonCrypto AES-256-CTR stream generation failed");
    }
#else
    unsigned int mac_len = 0;
    if (HMAC(EVP_sha256(),
             master_key.data(),
             static_cast<int>(master_key.size()),
             info.data(),
             info.size(),
             derived_key,
             &mac_len) == nullptr ||
        mac_len != 32) {
        throw std::runtime_error("OpenSSL HMAC-SHA256 derivation failed");
    }

    struct EvpGuard {
        EVP_CIPHER_CTX* ctx = nullptr;
        ~EvpGuard() {
            if (ctx) EVP_CIPHER_CTX_free(ctx);
        }
    } eguard{EVP_CIPHER_CTX_new()};

    if (!eguard.ctx) {
        throw std::runtime_error("OpenSSL EVP_CIPHER_CTX_new failed");
    }
    if (EVP_EncryptInit_ex(eguard.ctx, EVP_aes_256_ctr(), nullptr, derived_key, iv) != 1) {
        throw std::runtime_error("OpenSSL AES-256-CTR init failed");
    }
    int out_len = 0;
    if (EVP_EncryptUpdate(eguard.ctx,
                          stream.data(),
                          &out_len,
                          zeros.data(),
                          static_cast<int>(total_bytes)) != 1 ||
        static_cast<size_t>(out_len) != total_bytes) {
        throw std::runtime_error("OpenSSL AES-256-CTR stream generation failed");
    }
#endif

    out_r0.resize(num_slots);
    out_r1.resize(num_slots);
    for (size_t m = 0; m < num_slots; ++m) {
        unsigned __int128 v0 = 0;
        unsigned __int128 v1 = 0;
        std::memcpy(&v0, stream.data() + (2 * m) * 16, 16);
        std::memcpy(&v1, stream.data() + (2 * m + 1) * 16, 16);
        out_r0[m] = static_cast<uint64_t>(v0 % prime);
        out_r1[m] = static_cast<uint64_t>(v1 % prime);
    }
}

struct LimbRepKey {
    std::array<uint8_t, kPrfKeyBytes> prf_key{};
    uint64_t alpha = 0;
    uint64_t alpha_inv = 0;

    void zeroize() noexcept {
        secure_zero(prf_key.data(), prf_key.size());
        secure_zero(&alpha, sizeof(alpha));
        secure_zero(&alpha_inv, sizeof(alpha_inv));
    }
};

struct HalSecretKey {
    size_t ring_dim = 0;
    std::vector<uint64_t> moduli;
    std::vector<std::array<LimbRepKey, kParallelReps>> keys;

    HalSecretKey() = default;
    HalSecretKey(const HalSecretKey&) = default;
    HalSecretKey& operator=(const HalSecretKey&) = default;
    HalSecretKey(HalSecretKey&&) noexcept = default;
    HalSecretKey& operator=(HalSecretKey&&) noexcept = default;

    ~HalSecretKey() {
        for (auto& limb_keys : keys) {
            for (auto& rep_key : limb_keys) {
                rep_key.zeroize();
            }
        }
    }

    double soundness_bits(uint64_t circuit_degree = 2) const {
        if (moduli.empty()) return 0.0;
        uint64_t min_q = moduli[0];
        for (uint64_t q : moduli) {
            if (q < min_q) min_q = q;
        }
        double per_rep = std::log2(static_cast<double>(min_q)) -
                         std::log2(static_cast<double>(circuit_degree));
        return per_rep * static_cast<double>(kParallelReps);
    }
};

struct HalFreshTag {
    std::string dataset_id;
    std::string label;
    size_t ring_dim = 0;
    std::vector<uint64_t> moduli;
    std::vector<std::array<std::vector<uint64_t>, kParallelReps>> y1_0;
    std::vector<std::array<std::vector<uint64_t>, kParallelReps>> y1_1;
};

struct HalEvalTag {
    std::string dataset_id;
    size_t ring_dim = 0;
    std::vector<uint64_t> moduli;
    std::vector<std::array<std::array<std::vector<uint64_t>, 3>, kParallelReps>> z1;
    std::vector<std::array<std::array<std::vector<uint64_t>, 3>, kParallelReps>> z2;
};

struct VerifyReport {
    bool verified = false;
    size_t limbs_checked = 0;
    size_t parallel_reps = kParallelReps;
    size_t slots_per_limb = 0;
    double soundness_bits = 0.0;
    double verify_ms = 0.0;
    std::string reason;
};

inline std::vector<uint64_t> extract_moduli(const Ciphertext<DCRTPoly>& ct) {
    const auto& elems = ct->GetElements();
    if (elems.empty()) {
        throw std::runtime_error("Empty OpenFHE ciphertext");
    }
    const auto& towers = elems[0].GetAllElements();
    std::vector<uint64_t> moduli;
    moduli.reserve(towers.size());
    for (const auto& poly : towers) {
        moduli.push_back(poly.GetModulus().ConvertToInt<uint64_t>());
    }
    return moduli;
}

inline HalSecretKey keygen_from_ciphertext(const Ciphertext<DCRTPoly>& sample_ct) {
    HalSecretKey sk;
    const auto& elems = sample_ct->GetElements();
    if (elems.size() < 2) {
        throw std::runtime_error("Expected at least 2 polynomials in fresh CKKS ciphertext");
    }
    sk.ring_dim = elems[0].GetRingDimension();
    sk.moduli = extract_moduli(sample_ct);
    sk.keys.resize(sk.moduli.size());
    for (size_t j = 0; j < sk.moduli.size(); ++j) {
        uint64_t q = sk.moduli[j];
        for (size_t r = 0; r < kParallelReps; ++r) {
            os_random_bytes(sk.keys[j][r].prf_key.data(), kPrfKeyBytes);
            sk.keys[j][r].alpha = random_nonzero_mod(q);
            sk.keys[j][r].alpha_inv = inv_mod_prime(sk.keys[j][r].alpha, q);
        }
    }
    return sk;
}

inline HalFreshTag authenticate(const HalSecretKey& sk,
                                const std::string& dataset_id,
                                const std::string& label,
                                const Ciphertext<DCRTPoly>& ct) {
    const auto& elems = ct->GetElements();
    if (elems.size() != 2) {
        throw std::runtime_error("HAL Auth expects fresh degree-1 CKKS ciphertext (2 elements)");
    }
    if (elems[0].GetFormat() != Format::EVALUATION || elems[1].GetFormat() != Format::EVALUATION) {
        throw std::runtime_error("CKKS ciphertext must be in EVALUATION (NTT) format");
    }

    HalFreshTag tag;
    tag.dataset_id = dataset_id;
    tag.label = label;
    tag.ring_dim = sk.ring_dim;
    tag.moduli = sk.moduli;
    const size_t num_limbs = sk.moduli.size();
    tag.y1_0.resize(num_limbs);
    tag.y1_1.resize(num_limbs);

    const auto& c0_towers = elems[0].GetAllElements();
    const auto& c1_towers = elems[1].GetAllElements();
    if (c0_towers.size() != num_limbs || c1_towers.size() != num_limbs) {
        throw std::runtime_error("Ciphertext RNS limb count mismatch with HAL key");
    }

    std::vector<uint64_t> r0, r1;
    for (size_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = sk.moduli[j];
        const auto& p0 = c0_towers[j];
        const auto& p1 = c1_towers[j];
        if (p0.GetLength() != sk.ring_dim || p1.GetLength() != sk.ring_dim) {
            throw std::runtime_error("Ciphertext tower ring dimension mismatch");
        }
        for (size_t r = 0; r < kParallelReps; ++r) {
            derive_prf_stream_mod(sk.keys[j][r].prf_key, dataset_id, label, j, r, q, sk.ring_dim, r0, r1);
            const uint64_t a_inv = sk.keys[j][r].alpha_inv;
            auto& out0 = tag.y1_0[j][r];
            auto& out1 = tag.y1_1[j][r];
            out0.resize(sk.ring_dim);
            out1.resize(sk.ring_dim);
            for (size_t m = 0; m < sk.ring_dim; ++m) {
                uint64_t c0m = p0[m].ConvertToInt<uint64_t>();
                uint64_t c1m = p1[m].ConvertToInt<uint64_t>();
                out0[m] = mul_mod(sub_mod(r0[m], c0m, q), a_inv, q);
                out1[m] = mul_mod(sub_mod(r1[m], c1m, q), a_inv, q);
            }
        }
    }
    return tag;
}

inline HalFreshTag eval_sub(const HalFreshTag& a, const HalFreshTag& b) {
    if (a.ring_dim != b.ring_dim || a.moduli != b.moduli) {
        throw std::runtime_error("HAL EvalSub parameter mismatch");
    }
    const size_t num_limbs = a.moduli.size();
    if (a.y1_0.size() != num_limbs || a.y1_1.size() != num_limbs ||
        b.y1_0.size() != num_limbs || b.y1_1.size() != num_limbs) {
        throw std::runtime_error("HAL EvalSub tag limb bounds mismatch");
    }
    HalFreshTag out;
    out.dataset_id = a.dataset_id;
    out.label = "(" + a.label + "-" + b.label + ")";
    out.ring_dim = a.ring_dim;
    out.moduli = a.moduli;
    out.y1_0.resize(num_limbs);
    out.y1_1.resize(num_limbs);

    for (size_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = a.moduli[j];
        for (size_t r = 0; r < kParallelReps; ++r) {
            if (a.y1_0[j][r].size() != a.ring_dim || b.y1_0[j][r].size() != a.ring_dim ||
                a.y1_1[j][r].size() != a.ring_dim || b.y1_1[j][r].size() != a.ring_dim) {
                throw std::runtime_error("HAL EvalSub tag slot length mismatch");
            }
            out.y1_0[j][r].resize(a.ring_dim);
            out.y1_1[j][r].resize(a.ring_dim);
            for (size_t m = 0; m < a.ring_dim; ++m) {
                out.y1_0[j][r][m] = sub_mod(a.y1_0[j][r][m], b.y1_0[j][r][m], q);
                out.y1_1[j][r][m] = sub_mod(a.y1_1[j][r][m], b.y1_1[j][r][m], q);
            }
        }
    }
    return out;
}

inline HalEvalTag eval_mul(const Ciphertext<DCRTPoly>& ctA,
                           const HalFreshTag& tagA,
                           const Ciphertext<DCRTPoly>& ctB,
                           const HalFreshTag& tagB) {
    if (tagA.ring_dim != tagB.ring_dim || tagA.moduli != tagB.moduli) {
        throw std::runtime_error("HAL EvalMul parameter mismatch");
    }
    const auto& elA = ctA->GetElements();
    const auto& elB = ctB->GetElements();
    if (elA.size() != 2 || elB.size() != 2) {
        throw std::runtime_error("HAL EvalMul expects degree-1 input ciphertexts");
    }

    HalEvalTag out;
    out.dataset_id = tagA.dataset_id;
    out.ring_dim = tagA.ring_dim;
    out.moduli = tagA.moduli;
    const size_t num_limbs = tagA.moduli.size();
    out.z1.resize(num_limbs);
    out.z2.resize(num_limbs);

    const auto& a0_t = elA[0].GetAllElements();
    const auto& a1_t = elA[1].GetAllElements();
    const auto& b0_t = elB[0].GetAllElements();
    const auto& b1_t = elB[1].GetAllElements();
    if (a0_t.size() != num_limbs || a1_t.size() != num_limbs ||
        b0_t.size() != num_limbs || b1_t.size() != num_limbs) {
        throw std::runtime_error("HAL EvalMul ciphertext tower count mismatch");
    }

    for (size_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = tagA.moduli[j];
        for (size_t r = 0; r < kParallelReps; ++r) {
            for (int d = 0; d < 3; ++d) {
                out.z1[j][r][d].resize(tagA.ring_dim);
                out.z2[j][r][d].resize(tagA.ring_dim);
            }
            const auto& ya0 = tagA.y1_0[j][r];
            const auto& ya1 = tagA.y1_1[j][r];
            const auto& yb0 = tagB.y1_0[j][r];
            const auto& yb1 = tagB.y1_1[j][r];

            for (size_t m = 0; m < tagA.ring_dim; ++m) {
                const uint64_t a0 = a0_t[j][m].ConvertToInt<uint64_t>();
                const uint64_t a1 = a1_t[j][m].ConvertToInt<uint64_t>();
                const uint64_t b0 = b0_t[j][m].ConvertToInt<uint64_t>();
                const uint64_t b1 = b1_t[j][m].ConvertToInt<uint64_t>();

                out.z1[j][r][0][m] = add_mod(mul_mod(a0, yb0[m], q), mul_mod(ya0[m], b0, q), q);
                out.z1[j][r][1][m] = add_mod(
                    add_mod(mul_mod(a0, yb1[m], q), mul_mod(a1, yb0[m], q), q),
                    add_mod(mul_mod(ya0[m], b1, q), mul_mod(ya1[m], b0, q), q),
                    q);
                out.z1[j][r][2][m] = add_mod(mul_mod(a1, yb1[m], q), mul_mod(ya1[m], b1, q), q);

                out.z2[j][r][0][m] = mul_mod(ya0[m], yb0[m], q);
                out.z2[j][r][1][m] = add_mod(mul_mod(ya0[m], yb1[m], q), mul_mod(ya1[m], yb0[m], q), q);
                out.z2[j][r][2][m] = mul_mod(ya1[m], yb1[m], q);
            }
        }
    }
    return out;
}

enum class CircuitKind {
    SquaredDiff,
    DotProduct
};

inline VerifyReport verify_eval(const HalSecretKey& sk,
                                const std::string& expected_session_dataset_id,
                                const std::string& expected_enrolled_dataset_id,
                                const std::string& label_probe,
                                const std::string& label_enrolled,
                                CircuitKind circuit,
                                const Ciphertext<DCRTPoly>& ct_out,
                                const HalEvalTag& eval_tag) {
    auto t0 = std::chrono::steady_clock::now();
    auto finish = [&](VerifyReport& rep, bool ok, const std::string& msg) -> VerifyReport {
        auto t1 = std::chrono::steady_clock::now();
        rep.verify_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        rep.verified = ok;
        rep.reason = msg;
        return rep;
    };

    VerifyReport rep;
    rep.limbs_checked = sk.moduli.size();
    rep.parallel_reps = kParallelReps;
    rep.slots_per_limb = sk.ring_dim;
    rep.soundness_bits = sk.soundness_bits(2);

    if (eval_tag.dataset_id != expected_session_dataset_id) {
        return finish(rep, false, "Dataset ID mismatch (SSO session replay or cross-user substitution blocked)");
    }
    const auto& elems = ct_out->GetElements();
    if (elems.size() != 3) {
        return finish(rep, false, "Output ciphertext degree mismatch (expected degree-2 ciphertext with 3 polynomials)");
    }
    if (eval_tag.moduli != sk.moduli || eval_tag.ring_dim != sk.ring_dim) {
        return finish(rep, false, "RNS moduli or ring dimension mismatch");
    }

    const size_t num_limbs = sk.moduli.size();
    if (eval_tag.z1.size() != num_limbs || eval_tag.z2.size() != num_limbs) {
        return finish(rep, false, "HAL tag RNS limb count mismatch");
    }

    const auto& c0_t = elems[0].GetAllElements();
    const auto& c1_t = elems[1].GetAllElements();
    const auto& c2_t = elems[2].GetAllElements();
    if (c0_t.size() != num_limbs || c1_t.size() != num_limbs || c2_t.size() != num_limbs) {
        return finish(rep, false, "Ciphertext tower count mismatch");
    }

    // Validate all inner vector bounds before indexing
    for (size_t j = 0; j < num_limbs; ++j) {
        if (c0_t[j].GetLength() != sk.ring_dim || c1_t[j].GetLength() != sk.ring_dim ||
            c2_t[j].GetLength() != sk.ring_dim) {
            return finish(rep, false, "Ciphertext tower slot length mismatch");
        }
        for (size_t r = 0; r < kParallelReps; ++r) {
            for (int d = 0; d < 3; ++d) {
                if (eval_tag.z1[j][r][d].size() != sk.ring_dim ||
                    eval_tag.z2[j][r][d].size() != sk.ring_dim) {
                    return finish(rep, false, "HAL tag slot vector length mismatch");
                }
            }
        }
    }

    // Constant-time accumulation across ALL limbs, reps, Y-degrees, and slots
    uint64_t diff_acc = 0;
    std::vector<uint64_t> rp0, rp1, re0, re1;
    for (size_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = sk.moduli[j];
        for (size_t r = 0; r < kParallelReps; ++r) {
            derive_prf_stream_mod(sk.keys[j][r].prf_key, expected_session_dataset_id, label_probe, j, r, q, sk.ring_dim, rp0, rp1);
            derive_prf_stream_mod(sk.keys[j][r].prf_key, expected_enrolled_dataset_id, label_enrolled, j, r, q, sk.ring_dim, re0, re1);

            const uint64_t alpha = sk.keys[j][r].alpha;
            const uint64_t alpha2 = mul_mod(alpha, alpha, q);

            for (size_t m = 0; m < sk.ring_dim; ++m) {
                uint64_t exp0 = 0, exp1 = 0, exp2 = 0;
                if (circuit == CircuitKind::SquaredDiff) {
                    uint64_t d0 = sub_mod(rp0[m], re0[m], q);
                    uint64_t d1 = sub_mod(rp1[m], re1[m], q);
                    exp0 = mul_mod(d0, d0, q);
                    exp1 = mul_mod(2ULL, mul_mod(d0, d1, q), q);
                    exp2 = mul_mod(d1, d1, q);
                } else {
                    exp0 = mul_mod(rp0[m], re0[m], q);
                    exp1 = add_mod(mul_mod(rp0[m], re1[m], q), mul_mod(rp1[m], re0[m], q), q);
                    exp2 = mul_mod(rp1[m], re1[m], q);
                }

                uint64_t c0m = c0_t[j][m].ConvertToInt<uint64_t>();
                uint64_t c1m = c1_t[j][m].ConvertToInt<uint64_t>();
                uint64_t c2m = c2_t[j][m].ConvertToInt<uint64_t>();

                uint64_t lhs0 = add_mod(c0m, add_mod(mul_mod(eval_tag.z1[j][r][0][m], alpha, q), mul_mod(eval_tag.z2[j][r][0][m], alpha2, q), q), q);
                uint64_t lhs1 = add_mod(c1m, add_mod(mul_mod(eval_tag.z1[j][r][1][m], alpha, q), mul_mod(eval_tag.z2[j][r][1][m], alpha2, q), q), q);
                uint64_t lhs2 = add_mod(c2m, add_mod(mul_mod(eval_tag.z1[j][r][2][m], alpha, q), mul_mod(eval_tag.z2[j][r][2][m], alpha2, q), q), q);

                diff_acc |= (lhs0 ^ exp0);
                diff_acc |= (lhs1 ^ exp1);
                diff_acc |= (lhs2 ^ exp2);
            }
        }
    }

    return finish(
        rep,
        diff_acc == 0,
        (diff_acc == 0)
            ? "HAL CF13 verification passed (constant-time across all RNS limbs & slots)"
            : "HAL CF13 verification FAILED: ciphertext or tag tampered — decryption aborted");
}

}  // namespace hal_ckks
