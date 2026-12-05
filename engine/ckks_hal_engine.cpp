#include "hal_cf13.hpp"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

using namespace lbcrypto;
using namespace hal_ckks;

namespace {

constexpr uint32_t kDefaultBatchSize = 64;

struct UserClientVault {
    KeyPair<DCRTPoly> ckks_keys;
    HalSecretKey hal_sk;
    std::string enrolled_dataset_id;
    std::vector<double> enrolled_plaintext_ref;
};

struct UntrustedServerStore {
    Ciphertext<DCRTPoly> ct_enrolled;
    HalFreshTag tag_enrolled;

    bool has_cached_eval = false;
    Ciphertext<DCRTPoly> cached_ct_out;
    HalEvalTag cached_tag_out;
};

struct EngineState {
    std::mutex mu;
    bool initialized = false;
    bool quantum_mode = true;
    CryptoContext<DCRTPoly> cc;
    uint32_t ring_dim = 0;
    std::vector<uint64_t> moduli;
    // Keyless structural templates (from discarded ephemeral init keypair) used to reconstruct
    // degree-1 and degree-2 OpenFHE DCRTPoly ciphertexts from compact RNS-NTT wire payloads.
    Ciphertext<DCRTPoly> template_ct_deg1;
    Ciphertext<DCRTPoly> template_ct_deg2;
    std::map<std::string, UserClientVault> client_vaults;
    std::map<std::string, UntrustedServerStore> server_store;
    // Strictly key-free cloud store used by the wire-separated /api/cloud/* endpoints.
    std::map<std::string, UntrustedServerStore> cloud_only_store;
};

EngineState g_state;

// Complete RFC 8259 JSON escaping including all ASCII control characters 0x00..0x1F
std::string json_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    o << static_cast<char>(c);
                }
        }
    }
    return o.str();
}

char* dup_string(const std::string& s) {
    char* out = static_cast<char*>(std::malloc(s.size() + 1));
    if (out) {
        std::memcpy(out, s.c_str(), s.size() + 1);
    }
    return out;
}

int he_std_max_logq(uint32_t N, bool quantum) {
    if (!quantum) {
        switch (N) {
            case 1024: return 27;
            case 2048: return 54;
            case 4096: return 109;
            case 8192: return 218;
            case 16384: return 438;
            case 32768: return 881;
            default: return 0;
        }
    } else {
        switch (N) {
            case 1024: return 25;
            case 2048: return 51;
            case 4096: return 101;
            case 8192: return 202;
            case 16384: return 411;
            case 32768: return 827;
            default: return 0;
        }
    }
}

std::string preview_ct_hex(const Ciphertext<DCRTPoly>& ct) {
    const auto& elems = ct->GetElements();
    if (elems.empty()) return "";
    const auto& towers = elems[0].GetAllElements();
    if (towers.empty()) return "";
    const auto& tower0 = towers[0];
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    size_t count = std::min<size_t>(4, tower0.GetLength());
    for (size_t i = 0; i < count; ++i) {
        oss << std::setw(16) << tower0[i].ConvertToInt<uint64_t>();
        if (i + 1 < count) oss << ":";
    }
    return oss.str();
}

// ---- Compact little-endian binary & Base64 wire codecs for real Client-Cloud split ----

void append_bytes(std::vector<uint8_t>& buf, const void* ptr, size_t n) {
    const auto* p = static_cast<const uint8_t*>(ptr);
    buf.insert(buf.end(), p, p + n);
}

void append_u32(std::vector<uint8_t>& buf, uint32_t v) { append_bytes(buf, &v, sizeof(v)); }
void append_u64(std::vector<uint8_t>& buf, uint64_t v) { append_bytes(buf, &v, sizeof(v)); }
void append_f64(std::vector<uint8_t>& buf, double v) { append_bytes(buf, &v, sizeof(v)); }

void append_str(std::vector<uint8_t>& buf, const std::string& s) {
    if (s.size() > 65536) throw std::runtime_error("Wire string exceeds limit");
    append_u32(buf, static_cast<uint32_t>(s.size()));
    if (!s.empty()) append_bytes(buf, s.data(), s.size());
}

struct WireReader {
    const uint8_t* data;
    size_t size;
    size_t pos = 0;

    void read_raw(void* dst, size_t n) {
        if (n > size - pos) throw std::runtime_error("Truncated wire payload");
        std::memcpy(dst, data + pos, n);
        pos += n;
    }
    uint32_t u32() { uint32_t v = 0; read_raw(&v, sizeof(v)); return v; }
    uint64_t u64() { uint64_t v = 0; read_raw(&v, sizeof(v)); return v; }
    double f64() { double v = 0.0; read_raw(&v, sizeof(v)); return v; }
    std::string str() {
        uint32_t n = u32();
        if (n > 65536 || n > size - pos) throw std::runtime_error("Invalid wire string length");
        std::string s(reinterpret_cast<const char*>(data + pos), n);
        pos += n;
        return s;
    }
};

std::string base64_encode(const std::vector<uint8_t>& in) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= in.size()) {
        uint32_t v = (static_cast<uint32_t>(in[i]) << 16) |
                     (static_cast<uint32_t>(in[i + 1]) << 8) |
                     static_cast<uint32_t>(in[i + 2]);
        out.push_back(kTbl[(v >> 18) & 63]);
        out.push_back(kTbl[(v >> 12) & 63]);
        out.push_back(kTbl[(v >> 6) & 63]);
        out.push_back(kTbl[v & 63]);
        i += 3;
    }
    if (i < in.size()) {
        uint32_t v = static_cast<uint32_t>(in[i]) << 16;
        if (i + 1 < in.size()) v |= static_cast<uint32_t>(in[i + 1]) << 8;
        out.push_back(kTbl[(v >> 18) & 63]);
        out.push_back(kTbl[(v >> 12) & 63]);
        out.push_back((i + 1 < in.size()) ? kTbl[(v >> 6) & 63] : '=');
        out.push_back('=');
    }
    return out;
}

// Maximum serialized wire payload size (~12 MB base64 covers degree-2 ct + eval tag with margin)
constexpr size_t kMaxWireBase64Len = 12 * 1024 * 1024;

std::vector<uint8_t> base64_decode(const char* b64_c) {
    if (!b64_c) throw std::runtime_error("Null base64 input");
    static const std::array<int8_t, 256> kDec = []() {
        std::array<int8_t, 256> tbl{};
        tbl.fill(-1);
        for (int c = 'A'; c <= 'Z'; ++c) tbl[static_cast<size_t>(c)] = static_cast<int8_t>(c - 'A');
        for (int c = 'a'; c <= 'z'; ++c) tbl[static_cast<size_t>(c)] = static_cast<int8_t>(c - 'a' + 26);
        for (int c = '0'; c <= '9'; ++c) tbl[static_cast<size_t>(c)] = static_cast<int8_t>(c - '0' + 52);
        tbl[static_cast<size_t>('+')] = 62;
        tbl[static_cast<size_t>('/')] = 63;
        return tbl;
    }();
    size_t len = std::strlen(b64_c);
    if (len > kMaxWireBase64Len) {
        throw std::runtime_error("Wire base64 payload exceeds maximum allowed size");
    }
    std::vector<uint8_t> out;
    out.reserve((len * 3) / 4);
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(b64_c[i]);
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int8_t v = kDec[c];
        if (v < 0) throw std::runtime_error("Invalid base64 character in wire payload");
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

std::vector<uint8_t> serialize_ct(const Ciphertext<DCRTPoly>& ct) {
    const auto& elems = ct->GetElements();
    if (elems.size() != 2 && elems.size() != 3) {
        throw std::runtime_error("Wire serializer expects degree-1 (2 polys) or degree-2 (3 polys) ciphertext");
    }
    const auto& towers0 = elems[0].GetAllElements();
    uint32_t num_polys = static_cast<uint32_t>(elems.size());
    uint32_t num_limbs = static_cast<uint32_t>(towers0.size());
    uint32_t ring_dim = static_cast<uint32_t>(elems[0].GetRingDimension());

    std::vector<uint8_t> buf;
    buf.reserve(64 + static_cast<size_t>(num_polys) * num_limbs * ring_dim * sizeof(uint64_t));
    append_bytes(buf, "CKCT", 4);
    append_u32(buf, num_polys);
    append_u32(buf, num_limbs);
    append_u32(buf, ring_dim);
    append_u32(buf, static_cast<uint32_t>(ct->GetNoiseScaleDeg()));
    append_u32(buf, static_cast<uint32_t>(ct->GetLevel()));
    append_u32(buf, static_cast<uint32_t>(ct->GetSlots()));
    append_f64(buf, ct->GetScalingFactor());
    for (uint32_t j = 0; j < num_limbs; ++j) {
        append_u64(buf, towers0[j].GetModulus().ConvertToInt<uint64_t>());
    }
    for (uint32_t p = 0; p < num_polys; ++p) {
        if (elems[p].GetFormat() != Format::EVALUATION) {
            throw std::runtime_error("Ciphertext must be in EVALUATION (NTT) format");
        }
        const auto& towers = elems[p].GetAllElements();
        for (uint32_t j = 0; j < num_limbs; ++j) {
            const auto& poly = towers[j];
            for (uint32_t m = 0; m < ring_dim; ++m) {
                append_u64(buf, poly[m].ConvertToInt<uint64_t>());
            }
        }
    }
    return buf;
}

Ciphertext<DCRTPoly> deserialize_ct(const std::vector<uint8_t>& raw, uint32_t expected_polys = 0) {
    WireReader r{raw.data(), raw.size(), 0};
    char magic[4];
    r.read_raw(magic, 4);
    if (std::memcmp(magic, "CKCT", 4) != 0) throw std::runtime_error("Invalid CKCT wire magic");
    uint32_t num_polys = r.u32();
    uint32_t num_limbs = r.u32();
    uint32_t ring_dim = r.u32();
    uint32_t noise_deg = r.u32();
    uint32_t level = r.u32();
    uint32_t slots = r.u32();
    double scale = r.f64();

    if (num_polys != 2 && num_polys != 3) throw std::runtime_error("Unsupported ciphertext polynomial count");
    if (expected_polys != 0 && num_polys != expected_polys) {
        throw std::runtime_error("Unexpected ciphertext polynomial degree for this wire stage");
    }
    if (!std::isfinite(scale) || scale <= 0.0) {
        throw std::runtime_error("Invalid ciphertext scaling factor");
    }
    if (ring_dim != g_state.ring_dim || num_limbs != g_state.moduli.size()) {
        throw std::runtime_error("Ciphertext parameters do not match active OpenFHE context");
    }
    for (uint32_t j = 0; j < num_limbs; ++j) {
        if (r.u64() != g_state.moduli[j]) {
            throw std::runtime_error("Ciphertext RNS modulus mismatch");
        }
    }

    auto ct = (num_polys == 2) ? g_state.template_ct_deg1->Clone()
                               : g_state.template_ct_deg2->Clone();
    // Security invariant: HAL CF13 authenticates the RNS polynomial coefficients (c0, c1, c2),
    // NOT OpenFHE decoding metadata. Pin noise_deg, level, slots, and scaling_factor strictly to
    // the local trusted OpenFHE template so a malicious evaluator cannot spoof scale/slots to
    // distort a verified ciphertext's decrypted risk score.
    if (noise_deg != ct->GetNoiseScaleDeg() ||
        level != ct->GetLevel() ||
        slots != ct->GetSlots() ||
        scale != ct->GetScalingFactor()) {
        throw std::runtime_error(
            "Ciphertext wire metadata mismatch (noise_deg/level/slots/scale pinned to local OpenFHE template)");
    }
    auto elems = ct->GetElements();
    for (uint32_t p = 0; p < num_polys; ++p) {
        for (uint32_t j = 0; j < num_limbs; ++j) {
            auto tower = elems[p].GetElementAtIndex(j);
            uint64_t q = g_state.moduli[j];
            for (uint32_t m = 0; m < ring_dim; ++m) {
                uint64_t coeff = r.u64();
                if (coeff >= q) throw std::runtime_error("Ciphertext coefficient out of RNS limb range");
                tower[m] = NativeInteger(coeff);
            }
            elems[p].SetElementAtIndex(j, std::move(tower));
        }
    }
    if (r.pos != r.size) {
        throw std::runtime_error("Unexpected trailing bytes in CKCT wire payload");
    }
    ct->SetElements(std::move(elems));
    return ct;
}

std::vector<uint8_t> serialize_fresh_tag(const HalFreshTag& tag) {
    uint32_t num_limbs = static_cast<uint32_t>(tag.moduli.size());
    uint32_t ring_dim = static_cast<uint32_t>(tag.ring_dim);
    std::vector<uint8_t> buf;
    buf.reserve(128 + static_cast<size_t>(num_limbs) * kParallelReps * 2 * ring_dim * sizeof(uint64_t));
    append_bytes(buf, "HFT1", 4);
    append_str(buf, tag.dataset_id);
    append_str(buf, tag.label);
    append_u32(buf, ring_dim);
    append_u32(buf, num_limbs);
    append_u32(buf, static_cast<uint32_t>(kParallelReps));
    for (uint64_t q : tag.moduli) append_u64(buf, q);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        for (size_t rep = 0; rep < kParallelReps; ++rep) {
            append_bytes(buf, tag.y1_0[j][rep].data(), ring_dim * sizeof(uint64_t));
            append_bytes(buf, tag.y1_1[j][rep].data(), ring_dim * sizeof(uint64_t));
        }
    }
    return buf;
}

HalFreshTag deserialize_fresh_tag(const std::vector<uint8_t>& raw) {
    WireReader r{raw.data(), raw.size(), 0};
    char magic[4];
    r.read_raw(magic, 4);
    if (std::memcmp(magic, "HFT1", 4) != 0) throw std::runtime_error("Invalid HFT1 wire magic");
    HalFreshTag tag;
    tag.dataset_id = r.str();
    tag.label = r.str();
    tag.ring_dim = r.u32();
    uint32_t num_limbs = r.u32();
    uint32_t reps = r.u32();
    if (tag.ring_dim != g_state.ring_dim || num_limbs != g_state.moduli.size() || reps != kParallelReps) {
        throw std::runtime_error("Fresh HAL tag parameters do not match active context");
    }
    tag.moduli.resize(num_limbs);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        tag.moduli[j] = r.u64();
        if (tag.moduli[j] != g_state.moduli[j]) throw std::runtime_error("Fresh HAL tag modulus mismatch");
    }
    tag.y1_0.resize(num_limbs);
    tag.y1_1.resize(num_limbs);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = tag.moduli[j];
        for (size_t rep = 0; rep < kParallelReps; ++rep) {
            tag.y1_0[j][rep].resize(tag.ring_dim);
            tag.y1_1[j][rep].resize(tag.ring_dim);
            r.read_raw(tag.y1_0[j][rep].data(), tag.ring_dim * sizeof(uint64_t));
            r.read_raw(tag.y1_1[j][rep].data(), tag.ring_dim * sizeof(uint64_t));
            for (size_t m = 0; m < tag.ring_dim; ++m) {
                if (tag.y1_0[j][rep][m] >= q || tag.y1_1[j][rep][m] >= q) {
                    throw std::runtime_error("Fresh HAL tag coefficient out of RNS limb range");
                }
            }
        }
    }
    if (r.pos != r.size) {
        throw std::runtime_error("Unexpected trailing bytes in HFT1 wire payload");
    }
    return tag;
}

std::vector<uint8_t> serialize_eval_tag(const HalEvalTag& tag) {
    uint32_t num_limbs = static_cast<uint32_t>(tag.moduli.size());
    uint32_t ring_dim = static_cast<uint32_t>(tag.ring_dim);
    std::vector<uint8_t> buf;
    buf.reserve(128 + static_cast<size_t>(num_limbs) * kParallelReps * 6 * ring_dim * sizeof(uint64_t));
    append_bytes(buf, "HET2", 4);
    append_str(buf, tag.dataset_id);
    append_u32(buf, ring_dim);
    append_u32(buf, num_limbs);
    append_u32(buf, static_cast<uint32_t>(kParallelReps));
    for (uint64_t q : tag.moduli) append_u64(buf, q);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        for (size_t rep = 0; rep < kParallelReps; ++rep) {
            for (int c = 0; c < 3; ++c) {
                append_bytes(buf, tag.z1[j][rep][c].data(), ring_dim * sizeof(uint64_t));
                append_bytes(buf, tag.z2[j][rep][c].data(), ring_dim * sizeof(uint64_t));
            }
        }
    }
    return buf;
}

HalEvalTag deserialize_eval_tag(const std::vector<uint8_t>& raw) {
    WireReader r{raw.data(), raw.size(), 0};
    char magic[4];
    r.read_raw(magic, 4);
    if (std::memcmp(magic, "HET2", 4) != 0) throw std::runtime_error("Invalid HET2 wire magic");
    HalEvalTag tag;
    tag.dataset_id = r.str();
    tag.ring_dim = r.u32();
    uint32_t num_limbs = r.u32();
    uint32_t reps = r.u32();
    if (tag.ring_dim != g_state.ring_dim || num_limbs != g_state.moduli.size() || reps != kParallelReps) {
        throw std::runtime_error("Evaluated HAL tag parameters do not match active context");
    }
    tag.moduli.resize(num_limbs);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        tag.moduli[j] = r.u64();
        if (tag.moduli[j] != g_state.moduli[j]) throw std::runtime_error("Evaluated HAL tag modulus mismatch");
    }
    tag.z1.resize(num_limbs);
    tag.z2.resize(num_limbs);
    for (uint32_t j = 0; j < num_limbs; ++j) {
        const uint64_t q = tag.moduli[j];
        for (size_t rep = 0; rep < kParallelReps; ++rep) {
            for (int c = 0; c < 3; ++c) {
                tag.z1[j][rep][c].resize(tag.ring_dim);
                tag.z2[j][rep][c].resize(tag.ring_dim);
                r.read_raw(tag.z1[j][rep][c].data(), tag.ring_dim * sizeof(uint64_t));
                r.read_raw(tag.z2[j][rep][c].data(), tag.ring_dim * sizeof(uint64_t));
                for (size_t m = 0; m < tag.ring_dim; ++m) {
                    if (tag.z1[j][rep][c][m] >= q || tag.z2[j][rep][c][m] >= q) {
                        throw std::runtime_error("Evaluated HAL tag coefficient out of RNS limb range");
                    }
                }
            }
        }
    }
    if (r.pos != r.size) {
        throw std::runtime_error("Unexpected trailing bytes in HET2 wire payload");
    }
    return tag;
}

}  // namespace

extern "C" {

void ckks_hal_free_str(char* ptr) {
    std::free(ptr);
}

char* ckks_hal_init(int quantum_security) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    try {
        auto t0 = std::chrono::steady_clock::now();

        CCParams<CryptoContextCKKSRNS> params;
        g_state.quantum_mode = (quantum_security != 0);
        params.SetSecurityLevel(g_state.quantum_mode ? HEStd_128_quantum : HEStd_128_classic);

        params.SetMultiplicativeDepth(1);
        params.SetScalingModSize(50);
        params.SetFirstModSize(60);
        params.SetScalingTechnique(FIXEDMANUAL);
        params.SetBatchSize(kDefaultBatchSize);

        CryptoContext<DCRTPoly> cc = GenCryptoContext(params);
        cc->Enable(PKE);
        cc->Enable(LEVELEDSHE);

        auto tmp_kp = cc->KeyGen();
        std::vector<double> dummy(kDefaultBatchSize, 0.0);
        auto tmp_pt = cc->MakeCKKSPackedPlaintext(dummy);
        auto tmp_ct = cc->Encrypt(tmp_kp.publicKey, tmp_pt);

        g_state.cc = cc;
        g_state.ring_dim = cc->GetRingDimension();
        g_state.moduli = extract_moduli(tmp_ct);
        g_state.template_ct_deg1 = tmp_ct->Clone();
        g_state.template_ct_deg2 = cc->EvalMultNoRelin(tmp_ct, tmp_ct);
        g_state.client_vaults.clear();
        g_state.server_store.clear();
        g_state.cloud_only_store.clear();
        g_state.initialized = true;

        auto t1 = std::chrono::steady_clock::now();
        double init_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        double total_log2_q = 0.0;
        std::ostringstream mods_json;
        mods_json << "[";
        for (size_t i = 0; i < g_state.moduli.size(); ++i) {
            double bits = std::log2(static_cast<double>(g_state.moduli[i]));
            total_log2_q += bits;
            mods_json << "{\"limb\":" << i
                      << ",\"prime\":\"" << g_state.moduli[i] << "\""
                      << ",\"bits\":" << std::fixed << std::setprecision(2) << bits << "}";
            if (i + 1 < g_state.moduli.size()) mods_json << ",";
        }
        mods_json << "]";

        int max_classic = he_std_max_logq(g_state.ring_dim, false);
        int max_quantum = he_std_max_logq(g_state.ring_dim, true);
        bool meets_classic = (total_log2_q <= static_cast<double>(max_classic));
        bool meets_quantum = (total_log2_q <= static_cast<double>(max_quantum));

        HalSecretKey tmp_hal = keygen_from_ciphertext(tmp_ct);
        double hal_soundness = tmp_hal.soundness_bits(2);

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2)
            << "{"
            << "\"ok\":true,"
            << "\"openfhe_version\":\"1.6.1\","
            << "\"scheme\":\"CKKSRNS\","
            << "\"scaling_technique\":\"FIXEDMANUAL\","
            << "\"security_level\":\"" << (g_state.quantum_mode ? "HEStd_128_quantum" : "HEStd_128_classic") << "\","
            << "\"ring_dimension\":" << g_state.ring_dim << ","
            << "\"batch_size\":" << kDefaultBatchSize << ","
            << "\"rns_limbs\":" << mods_json.str() << ","
            << "\"total_log2_q\":" << total_log2_q << ","
            << "\"he_std_max_log2_q_classic\":" << max_classic << ","
            << "\"he_std_max_log2_q_quantum\":" << max_quantum << ","
            << "\"meets_he_std_128_classic\":" << (meets_classic ? "true" : "false") << ","
            << "\"meets_he_std_128_quantum\":" << (meets_quantum ? "true" : "false") << ","
            << "\"hal_scheme\":\"Hardened CF13 (MIT fork + t=3 parallel RNS keys + HMAC-SHA256/AES-256-CTR + CT verify)\","
            << "\"hal_parallel_reps\":" << kParallelReps << ","
            << "\"hal_soundness_bits\":" << hal_soundness << ","
            << "\"init_ms\":" << init_ms
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_enroll(const char* user_id_c,
                      const char* dataset_id_enroll_c,
                      const double* vec,
                      int len) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) {
        return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    }
    if (!user_id_c || !dataset_id_enroll_c || !vec) {
        return dup_string("{\"ok\":false,\"error\":\"Null pointer argument passed to ckks_hal_enroll\"}");
    }
    try {
        std::string user_id(user_id_c);
        std::string d_enroll(dataset_id_enroll_c);
        if (user_id.empty() || d_enroll.empty()) {
            throw std::runtime_error("user_id and dataset_id_enroll must be non-empty");
        }
        if (len <= 0 || static_cast<uint32_t>(len) > kDefaultBatchSize) {
            throw std::runtime_error("Embedding length must be in 1..64");
        }
        std::vector<double> padded(kDefaultBatchSize, 0.0);
        for (int i = 0; i < len; ++i) {
            if (!std::isfinite(vec[i])) {
                throw std::runtime_error("Embedding contains non-finite value (NaN or Inf)");
            }
            padded[i] = vec[i];
        }

        auto t0 = std::chrono::steady_clock::now();
        auto kp = g_state.cc->KeyGen();
        auto t1 = std::chrono::steady_clock::now();

        auto pt = g_state.cc->MakeCKKSPackedPlaintext(padded);
        auto ct_enrolled = g_state.cc->Encrypt(kp.publicKey, pt);
        auto t2 = std::chrono::steady_clock::now();

        HalSecretKey hal_sk = keygen_from_ciphertext(ct_enrolled);
        HalFreshTag tag_enrolled = authenticate(hal_sk, d_enroll, "enrolled_template", ct_enrolled);
        auto t3 = std::chrono::steady_clock::now();

        UserClientVault vault;
        vault.ckks_keys = kp;
        vault.hal_sk = std::move(hal_sk);
        vault.enrolled_dataset_id = d_enroll;
        vault.enrolled_plaintext_ref.assign(vec, vec + len);

        UntrustedServerStore store;
        store.ct_enrolled = ct_enrolled;
        store.tag_enrolled = std::move(tag_enrolled);
        store.has_cached_eval = false;

        double soundness = vault.hal_sk.soundness_bits(2);
        std::string ct_hex = preview_ct_hex(ct_enrolled);

        g_state.client_vaults[user_id] = std::move(vault);
        g_state.server_store[user_id] = std::move(store);

        double keygen_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        double enc_ms = std::chrono::duration<double, std::milli>(t2 - t1).count();
        double hal_auth_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"enrolled_dataset_id\":\"" << json_escape(d_enroll) << "\","
            << "\"embedding_dim\":" << len << ","
            << "\"keygen_ms\":" << keygen_ms << ","
            << "\"encrypt_ms\":" << enc_ms << ","
            << "\"hal_auth_ms\":" << hal_auth_ms << ","
            << "\"hal_soundness_bits\":" << soundness << ","
            << "\"ct_enrolled_preview_hex\":\"" << ct_hex << "\""
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_auth_eval(const char* user_id_c,
                         const char* dataset_id_session_c,
                         const double* probe_vec,
                         int len,
                         const char* circuit_mode_c,
                         const char* tamper_mode_c,
                         double threshold) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) {
        return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    }
    if (!user_id_c || !dataset_id_session_c || !probe_vec || !circuit_mode_c || !tamper_mode_c) {
        return dup_string("{\"ok\":false,\"error\":\"Null pointer argument passed to ckks_hal_auth_eval\"}");
    }
    if (!std::isfinite(threshold)) {
        return dup_string("{\"ok\":false,\"error\":\"Threshold must be finite\"}");
    }
    try {
        std::string user_id(user_id_c);
        std::string d_session(dataset_id_session_c);
        std::string circuit_str(circuit_mode_c);
        std::string tamper(tamper_mode_c);

        auto vit = g_state.client_vaults.find(user_id);
        auto sit = g_state.server_store.find(user_id);
        if (vit == g_state.client_vaults.end() || sit == g_state.server_store.end()) {
            throw std::runtime_error("User not enrolled");
        }
        auto& vault = vit->second;
        auto& server = sit->second;

        if (len <= 0 || static_cast<size_t>(len) != vault.enrolled_plaintext_ref.size()) {
            throw std::runtime_error("Probe dimension does not match enrolled template");
        }
        for (int i = 0; i < len; ++i) {
            if (!std::isfinite(probe_vec[i])) {
                throw std::runtime_error("Probe vector contains non-finite value (NaN or Inf)");
            }
        }

        CircuitKind circuit = (circuit_str == "dot_product") ? CircuitKind::DotProduct
                                                             : CircuitKind::SquaredDiff;

        double expected_val = 0.0;
        for (int i = 0; i < len; ++i) {
            if (circuit == CircuitKind::SquaredDiff) {
                double d = probe_vec[i] - vault.enrolled_plaintext_ref[i];
                expected_val += d * d;
            } else {
                expected_val += probe_vec[i] * vault.enrolled_plaintext_ref[i];
            }
        }

        std::vector<double> padded(kDefaultBatchSize, 0.0);
        for (int i = 0; i < len; ++i) padded[i] = probe_vec[i];

        auto t0 = std::chrono::steady_clock::now();
        auto pt_probe = g_state.cc->MakeCKKSPackedPlaintext(padded);
        auto ct_probe = g_state.cc->Encrypt(vault.ckks_keys.publicKey, pt_probe);
        auto t1 = std::chrono::steady_clock::now();

        HalFreshTag tag_probe = authenticate(vault.hal_sk, d_session, "probe", ct_probe);
        auto t2 = std::chrono::steady_clock::now();

        Ciphertext<DCRTPoly> ct_out;
        HalEvalTag tag_out;
        if (circuit == CircuitKind::SquaredDiff) {
            auto ct_diff = g_state.cc->EvalSub(ct_probe, server.ct_enrolled);
            auto tag_diff = eval_sub(tag_probe, server.tag_enrolled);
            ct_out = g_state.cc->EvalMultNoRelin(ct_diff, ct_diff);
            tag_out = eval_mul(ct_diff, tag_diff, ct_diff, tag_diff);
        } else {
            ct_out = g_state.cc->EvalMultNoRelin(ct_probe, server.ct_enrolled);
            tag_out = eval_mul(ct_probe, tag_probe, server.ct_enrolled, server.tag_enrolled);
        }
        auto t3 = std::chrono::steady_clock::now();

        if (tamper == "none") {
            server.cached_ct_out = ct_out->Clone();
            server.cached_tag_out = tag_out;
            server.has_cached_eval = true;
        }

        std::string attack_desc = "None (honest evaluator)";
        if (tamper == "bitflip_ciphertext" || tamper == "bitflip_c0") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[0].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[0].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious server flipped 1 bit in RNS limb 0, slot 0 of ct_out[0] (c0)";
        } else if (tamper == "bitflip_c1") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[1].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[1].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious server flipped 1 bit in RNS limb 0, slot 0 of ct_out[1] (c1)";
        } else if (tamper == "bitflip_c2") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[2].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[2].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious server flipped 1 bit in RNS limb 0, slot 0 of ct_out[2] (c2)";
        } else if (tamper == "forge_score_zero") {
            std::vector<double> zeros(kDefaultBatchSize, 0.0);
            auto pt_zero = g_state.cc->MakeCKKSPackedPlaintext(zeros);
            auto ct_z = g_state.cc->Encrypt(vault.ckks_keys.publicKey, pt_zero);
            ct_out = g_state.cc->EvalMultNoRelin(ct_z, ct_z);
            attack_desc = "Malicious server swapped ct_out with an encryption of 0.0 to fake a zero-risk clinical score";
        } else if (tamper == "replay_session") {
            if (server.has_cached_eval) {
                ct_out = server.cached_ct_out->Clone();
                tag_out = server.cached_tag_out;
                if (tag_out.dataset_id == d_session) {
                    tag_out.dataset_id = d_session + "_REPLAYED_OLD_JTI";
                }
            } else {
                tag_out.dataset_id = "REPLAYED_PRIOR_SSO_SESSION_JTI";
            }
            attack_desc = "Malicious server replayed a valid (ct_out, tag_out) from an earlier SSO session";
        } else if (tamper == "tamper_tag") {
            uint64_t q0 = tag_out.moduli[0];
            tag_out.z1[0][0][0][0] = add_mod(tag_out.z1[0][0][0][0], 1ULL, q0);
            attack_desc = "Malicious server modified 1 scalar in HAL tag z1[0][0][0][0]";
        }

        std::string ct_out_hex = preview_ct_hex(ct_out);

        VerifyReport vrep = verify_eval(
            vault.hal_sk,
            d_session,
            vault.enrolled_dataset_id,
            "probe",
            "enrolled_template",
            circuit,
            ct_out,
            tag_out);

        bool decrypt_invoked = false;
        double decrypt_ms = 0.0;
        double decrypted_val = 0.0;
        double abs_error = 0.0;
        bool auth_granted = false;

        if (vrep.verified) {
            decrypt_invoked = true;
            auto td0 = std::chrono::steady_clock::now();
            Plaintext pt_res;
            g_state.cc->Decrypt(vault.ckks_keys.secretKey, ct_out, &pt_res);
            pt_res->SetLength(len);
            auto vals = pt_res->GetRealPackedValue();
            auto td1 = std::chrono::steady_clock::now();
            decrypt_ms = std::chrono::duration<double, std::milli>(td1 - td0).count();

            for (int i = 0; i < len; ++i) {
                decrypted_val += vals[i];
            }
            abs_error = std::fabs(decrypted_val - expected_val);

            if (circuit == CircuitKind::SquaredDiff) {
                auth_granted = (decrypted_val <= threshold);
            } else {
                auth_granted = (decrypted_val >= threshold);
            }
        }

        double encrypt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        double hal_auth_ms = std::chrono::duration<double, std::milli>(t2 - t1).count();
        double server_eval_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(6)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"embedding_dim\":" << len << ","
            << "\"dataset_id_session\":\"" << json_escape(d_session) << "\","
            << "\"dataset_id_enrolled\":\"" << json_escape(vault.enrolled_dataset_id) << "\","
            << "\"circuit_mode\":\"" << json_escape(circuit_str) << "\","
            << "\"tamper_mode\":\"" << json_escape(tamper) << "\","
            << "\"attack_description\":\"" << json_escape(attack_desc) << "\","
            << "\"hal_verified\":" << (vrep.verified ? "true" : "false") << ","
            << "\"hal_reason\":\"" << json_escape(vrep.reason) << "\","
            << "\"hal_limbs_checked\":" << vrep.limbs_checked << ","
            << "\"hal_parallel_reps\":" << vrep.parallel_reps << ","
            << "\"hal_slots_per_limb\":" << vrep.slots_per_limb << ","
            << "\"hal_poly_components_checked\":3,"
            << "\"hal_total_checks\":" << (vrep.limbs_checked * vrep.parallel_reps * vrep.slots_per_limb * 3) << ","
            << "\"hal_soundness_bits\":" << std::setprecision(2) << vrep.soundness_bits << ","
            << "\"decrypt_invoked\":" << (decrypt_invoked ? "true" : "false") << ","
            << "\"auth_granted\":" << (auth_granted ? "true" : "false") << ","
            << "\"threshold\":" << std::setprecision(6) << threshold << ","
            << "\"expected_plaintext_score\":" << std::setprecision(12) << expected_val << ","
            << "\"ckks_decrypted_score\":" << (decrypt_invoked ? decrypted_val : -1.0) << ","
            << "\"ckks_abs_error\":" << std::scientific << std::setprecision(4) << (decrypt_invoked ? abs_error : -1.0) << std::fixed << ","
            << "\"ct_out_degree\":" << (ct_out->GetElements().size() - 1) << ","
            << "\"ct_out_preview_hex\":\"" << ct_out_hex << "\","
            << "\"timings_ms\":{"
            << "\"client_ckks_encrypt\":" << std::setprecision(3) << encrypt_ms << ","
            << "\"client_hal_auth\":" << hal_auth_ms << ","
            << "\"server_blind_eval\":" << server_eval_ms << ","
            << "\"client_hal_verify\":" << vrep.verify_ms << ","
            << "\"client_ckks_decrypt\":" << decrypt_ms << ","
            << "\"total\":" << (encrypt_ms + hal_auth_ms + server_eval_ms + vrep.verify_ms + decrypt_ms)
            << "}"
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

// ============================================================================
// Phase B: Physically Separated Client-Cloud Wire-Split C-ABI
// Workstation process calls ONLY ckks_hal_client_* (holds sk_CKKS + sk_HAL).
// Stateless cloud evaluator calls ONLY ckks_hal_cloud_* (ZERO secret keys).
// ============================================================================

char* ckks_hal_client_enroll_wire(const char* user_id_c,
                                  const char* dataset_id_enroll_c,
                                  const double* vec,
                                  int len) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    if (!user_id_c || !dataset_id_enroll_c || !vec) {
        return dup_string("{\"ok\":false,\"error\":\"Null argument to ckks_hal_client_enroll_wire\"}");
    }
    try {
        std::string user_id(user_id_c);
        std::string d_enroll(dataset_id_enroll_c);
        if (user_id.empty() || d_enroll.empty()) throw std::runtime_error("user_id and dataset_id must be non-empty");
        if (len <= 0 || static_cast<uint32_t>(len) > kDefaultBatchSize) {
            throw std::runtime_error("Embedding length must be in 1..64");
        }
        std::vector<double> padded(kDefaultBatchSize, 0.0);
        for (int i = 0; i < len; ++i) {
            if (!std::isfinite(vec[i])) throw std::runtime_error("Embedding contains non-finite value");
            padded[i] = vec[i];
        }

        auto t0 = std::chrono::steady_clock::now();
        auto kp = g_state.cc->KeyGen();
        auto t1 = std::chrono::steady_clock::now();
        auto pt = g_state.cc->MakeCKKSPackedPlaintext(padded);
        auto ct_enrolled = g_state.cc->Encrypt(kp.publicKey, pt);
        auto t2 = std::chrono::steady_clock::now();
        HalSecretKey hal_sk = keygen_from_ciphertext(ct_enrolled);
        HalFreshTag tag_enrolled = authenticate(hal_sk, d_enroll, "enrolled_template", ct_enrolled);
        auto t3 = std::chrono::steady_clock::now();

        auto ct_bytes = serialize_ct(ct_enrolled);
        auto tag_bytes = serialize_fresh_tag(tag_enrolled);
        std::string ct_b64 = base64_encode(ct_bytes);
        std::string tag_b64 = base64_encode(tag_bytes);
        auto t4 = std::chrono::steady_clock::now();

        UserClientVault vault;
        vault.ckks_keys = kp;
        vault.hal_sk = std::move(hal_sk);
        vault.enrolled_dataset_id = d_enroll;
        vault.enrolled_plaintext_ref.assign(vec, vec + len);

        double soundness = vault.hal_sk.soundness_bits(2);
        std::string ct_hex = preview_ct_hex(ct_enrolled);
        g_state.client_vaults[user_id] = std::move(vault);

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"enrolled_dataset_id\":\"" << json_escape(d_enroll) << "\","
            << "\"embedding_dim\":" << len << ","
            << "\"ct_base_bytes\":" << ct_bytes.size() << ","
            << "\"tag_base_bytes\":" << tag_bytes.size() << ","
            << "\"ct_base_b64\":\"" << ct_b64 << "\","
            << "\"tag_base_b64\":\"" << tag_b64 << "\","
            << "\"ct_enrolled_preview_hex\":\"" << ct_hex << "\","
            << "\"hal_soundness_bits\":" << soundness << ","
            << "\"keygen_ms\":" << std::chrono::duration<double, std::milli>(t1 - t0).count() << ","
            << "\"encrypt_ms\":" << std::chrono::duration<double, std::milli>(t2 - t1).count() << ","
            << "\"hal_auth_ms\":" << std::chrono::duration<double, std::milli>(t3 - t2).count() << ","
            << "\"serialize_ms\":" << std::chrono::duration<double, std::milli>(t4 - t3).count()
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_cloud_store_enrolled(const char* user_id_c,
                                    const char* ct_base_b64_c,
                                    const char* tag_base_b64_c) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    if (!user_id_c || !ct_base_b64_c || !tag_base_b64_c) {
        return dup_string("{\"ok\":false,\"error\":\"Null argument to ckks_hal_cloud_store_enrolled\"}");
    }
    try {
        std::string user_id(user_id_c);
        if (user_id.empty()) throw std::runtime_error("user_id must be non-empty");
        auto t0 = std::chrono::steady_clock::now();
        auto ct_raw = base64_decode(ct_base_b64_c);
        auto tag_raw = base64_decode(tag_base_b64_c);
        auto ct_enrolled = deserialize_ct(ct_raw, 2);
        auto tag_enrolled = deserialize_fresh_tag(tag_raw);
        auto t1 = std::chrono::steady_clock::now();

        UntrustedServerStore store;
        store.ct_enrolled = ct_enrolled;
        store.tag_enrolled = std::move(tag_enrolled);
        store.has_cached_eval = false;
        std::string hex = preview_ct_hex(ct_enrolled);
        g_state.cloud_only_store[user_id] = std::move(store);

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"cloud_holds_secret_keys\":false,"
            << "\"ct_base_bytes\":" << ct_raw.size() << ","
            << "\"tag_base_bytes\":" << tag_raw.size() << ","
            << "\"deserialize_ms\":" << std::chrono::duration<double, std::milli>(t1 - t0).count() << ","
            << "\"ct_enrolled_preview_hex\":\"" << hex << "\""
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_client_prepare_probe_wire(const char* user_id_c,
                                         const char* dataset_id_session_c,
                                         const double* probe_vec,
                                         int len) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    if (!user_id_c || !dataset_id_session_c || !probe_vec) {
        return dup_string("{\"ok\":false,\"error\":\"Null argument to ckks_hal_client_prepare_probe_wire\"}");
    }
    try {
        std::string user_id(user_id_c);
        std::string d_session(dataset_id_session_c);
        auto vit = g_state.client_vaults.find(user_id);
        if (vit == g_state.client_vaults.end()) throw std::runtime_error("User not enrolled in local workstation vault");
        const auto& vault = vit->second;
        if (len <= 0 || static_cast<size_t>(len) != vault.enrolled_plaintext_ref.size()) {
            throw std::runtime_error("Probe dimension mismatch");
        }
        std::vector<double> padded(kDefaultBatchSize, 0.0);
        for (int i = 0; i < len; ++i) {
            if (!std::isfinite(probe_vec[i])) throw std::runtime_error("Non-finite probe value");
            padded[i] = probe_vec[i];
        }

        auto t0 = std::chrono::steady_clock::now();
        auto pt_probe = g_state.cc->MakeCKKSPackedPlaintext(padded);
        auto ct_probe = g_state.cc->Encrypt(vault.ckks_keys.publicKey, pt_probe);
        auto t1 = std::chrono::steady_clock::now();
        HalFreshTag tag_probe = authenticate(vault.hal_sk, d_session, "probe", ct_probe);
        auto t2 = std::chrono::steady_clock::now();

        auto ct_bytes = serialize_ct(ct_probe);
        auto tag_bytes = serialize_fresh_tag(tag_probe);
        std::string ct_b64 = base64_encode(ct_bytes);
        std::string tag_b64 = base64_encode(tag_bytes);
        auto t3 = std::chrono::steady_clock::now();

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"dataset_id_session\":\"" << json_escape(d_session) << "\","
            << "\"ct_now_bytes\":" << ct_bytes.size() << ","
            << "\"tag_now_bytes\":" << tag_bytes.size() << ","
            << "\"ct_now_b64\":\"" << ct_b64 << "\","
            << "\"tag_now_b64\":\"" << tag_b64 << "\","
            << "\"ct_now_preview_hex\":\"" << preview_ct_hex(ct_probe) << "\","
            << "\"encrypt_ms\":" << std::chrono::duration<double, std::milli>(t1 - t0).count() << ","
            << "\"hal_auth_ms\":" << std::chrono::duration<double, std::milli>(t2 - t1).count() << ","
            << "\"serialize_ms\":" << std::chrono::duration<double, std::milli>(t3 - t2).count()
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_cloud_eval_wire(const char* user_id_c,
                               const char* circuit_mode_c,
                               const char* tamper_mode_c,
                               const char* ct_now_b64_c,
                               const char* tag_now_b64_c) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    if (!user_id_c || !circuit_mode_c || !tamper_mode_c || !ct_now_b64_c || !tag_now_b64_c) {
        return dup_string("{\"ok\":false,\"error\":\"Null argument to ckks_hal_cloud_eval_wire\"}");
    }
    try {
        std::string user_id(user_id_c);
        std::string circuit_str(circuit_mode_c);
        std::string tamper(tamper_mode_c);
        auto sit = g_state.cloud_only_store.find(user_id);
        if (sit == g_state.cloud_only_store.end()) {
            throw std::runtime_error("User has no enrolled ciphertext in cloud store");
        }
        auto& server = sit->second;

        auto t0 = std::chrono::steady_clock::now();
        auto ct_now_raw = base64_decode(ct_now_b64_c);
        auto tag_now_raw = base64_decode(tag_now_b64_c);
        auto ct_probe = deserialize_ct(ct_now_raw, 2);
        auto tag_probe = deserialize_fresh_tag(tag_now_raw);
        auto t1 = std::chrono::steady_clock::now();

        CircuitKind circuit = (circuit_str == "dot_product") ? CircuitKind::DotProduct
                                                             : CircuitKind::SquaredDiff;
        Ciphertext<DCRTPoly> ct_out;
        HalEvalTag tag_out;
        if (circuit == CircuitKind::SquaredDiff) {
            auto ct_diff = g_state.cc->EvalSub(ct_probe, server.ct_enrolled);
            auto tag_diff = eval_sub(tag_probe, server.tag_enrolled);
            ct_out = g_state.cc->EvalMultNoRelin(ct_diff, ct_diff);
            tag_out = eval_mul(ct_diff, tag_diff, ct_diff, tag_diff);
        } else {
            ct_out = g_state.cc->EvalMultNoRelin(ct_probe, server.ct_enrolled);
            tag_out = eval_mul(ct_probe, tag_probe, server.ct_enrolled, server.tag_enrolled);
        }
        auto t2 = std::chrono::steady_clock::now();

        if (tamper == "none") {
            server.cached_ct_out = ct_out->Clone();
            server.cached_tag_out = tag_out;
            server.has_cached_eval = true;
        }

        std::string attack_desc = "None (honest stateless cloud evaluator)";
        if (tamper == "bitflip_ciphertext" || tamper == "bitflip_c0") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[0].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[0].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious cloud flipped 1 bit in RNS limb 0, slot 0 of ct_out[0] (c0)";
        } else if (tamper == "bitflip_c1") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[1].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[1].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious cloud flipped 1 bit in RNS limb 0, slot 0 of ct_out[1] (c1)";
        } else if (tamper == "bitflip_c2") {
            auto elems = ct_out->GetElements();
            auto tower0 = elems[2].GetElementAtIndex(0);
            uint64_t orig = tower0[0].ConvertToInt<uint64_t>();
            uint64_t q0 = tower0.GetModulus().ConvertToInt<uint64_t>();
            tower0[0] = NativeInteger((orig ^ 1ULL) % q0);
            elems[2].SetElementAtIndex(0, std::move(tower0));
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious cloud flipped 1 bit in RNS limb 0, slot 0 of ct_out[2] (c2)";
        } else if (tamper == "forge_score_zero") {
            // Key-free trivial zero ciphertext (all polynomial coefficients = 0 decrypts to 0.0 under any sk)
            auto elems = ct_out->GetElements();
            for (auto& poly : elems) {
                for (size_t j = 0; j < g_state.moduli.size(); ++j) {
                    auto tower = poly.GetElementAtIndex(j);
                    for (size_t m = 0; m < g_state.ring_dim; ++m) tower[m] = NativeInteger(0);
                    poly.SetElementAtIndex(j, std::move(tower));
                }
            }
            ct_out->SetElements(std::move(elems));
            attack_desc = "Malicious cloud forged an all-zero degree-2 ciphertext (decrypts to Risk=0.00)";
        } else if (tamper == "replay_session") {
            if (server.has_cached_eval) {
                ct_out = server.cached_ct_out->Clone();
                tag_out = server.cached_tag_out;
                if (tag_out.dataset_id == tag_probe.dataset_id) {
                    tag_out.dataset_id = tag_probe.dataset_id + "_REPLAYED_OLD_JTI";
                }
            } else {
                tag_out.dataset_id = "REPLAYED_PRIOR_SSO_SESSION_JTI";
            }
            attack_desc = "Malicious cloud replayed a prior session (ct_out, tag_out)";
        } else if (tamper == "tamper_tag") {
            uint64_t q0 = tag_out.moduli[0];
            tag_out.z1[0][0][0][0] = add_mod(tag_out.z1[0][0][0][0], 1ULL, q0);
            attack_desc = "Malicious cloud modified 1 scalar in HAL tag z1[0][0][0][0]";
        }

        auto ct_out_bytes = serialize_ct(ct_out);
        auto tag_out_bytes = serialize_eval_tag(tag_out);
        std::string ct_out_b64 = base64_encode(ct_out_bytes);
        std::string tag_out_b64 = base64_encode(tag_out_bytes);
        auto t3 = std::chrono::steady_clock::now();

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"cloud_holds_secret_keys\":false,"
            << "\"circuit_mode\":\"" << json_escape(circuit_str) << "\","
            << "\"tamper_mode\":\"" << json_escape(tamper) << "\","
            << "\"attack_description\":\"" << json_escape(attack_desc) << "\","
            << "\"ct_out_degree\":" << (ct_out->GetElements().size() - 1) << ","
            << "\"ct_out_bytes\":" << ct_out_bytes.size() << ","
            << "\"tag_out_bytes\":" << tag_out_bytes.size() << ","
            << "\"ct_out_b64\":\"" << ct_out_b64 << "\","
            << "\"tag_out_b64\":\"" << tag_out_b64 << "\","
            << "\"ct_out_preview_hex\":\"" << preview_ct_hex(ct_out) << "\","
            << "\"deserialize_ms\":" << std::chrono::duration<double, std::milli>(t1 - t0).count() << ","
            << "\"server_blind_eval_ms\":" << std::chrono::duration<double, std::milli>(t2 - t1).count() << ","
            << "\"serialize_ms\":" << std::chrono::duration<double, std::milli>(t3 - t2).count()
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

char* ckks_hal_client_verify_decrypt_wire(const char* user_id_c,
                                          const char* dataset_id_session_c,
                                          const char* circuit_mode_c,
                                          double threshold,
                                          const char* ct_out_b64_c,
                                          const char* tag_out_b64_c) {
    std::lock_guard<std::mutex> lock(g_state.mu);
    if (!g_state.initialized) return dup_string("{\"ok\":false,\"error\":\"Engine not initialized\"}");
    if (!user_id_c || !dataset_id_session_c || !circuit_mode_c || !ct_out_b64_c || !tag_out_b64_c) {
        return dup_string("{\"ok\":false,\"error\":\"Null argument to ckks_hal_client_verify_decrypt_wire\"}");
    }
    if (!std::isfinite(threshold)) return dup_string("{\"ok\":false,\"error\":\"Threshold must be finite\"}");
    try {
        std::string user_id(user_id_c);
        std::string d_session(dataset_id_session_c);
        std::string circuit_str(circuit_mode_c);

        auto vit = g_state.client_vaults.find(user_id);
        if (vit == g_state.client_vaults.end()) throw std::runtime_error("User not enrolled in local workstation vault");
        const auto& vault = vit->second;

        auto t0 = std::chrono::steady_clock::now();
        auto ct_out_raw = base64_decode(ct_out_b64_c);
        auto tag_out_raw = base64_decode(tag_out_b64_c);
        auto ct_out = deserialize_ct(ct_out_raw, 3);
        auto tag_out = deserialize_eval_tag(tag_out_raw);
        auto t1 = std::chrono::steady_clock::now();

        CircuitKind circuit = (circuit_str == "dot_product") ? CircuitKind::DotProduct
                                                             : CircuitKind::SquaredDiff;
        VerifyReport vrep = verify_eval(
            vault.hal_sk,
            d_session,
            vault.enrolled_dataset_id,
            "probe",
            "enrolled_template",
            circuit,
            ct_out,
            tag_out);

        bool decrypt_invoked = false;
        double decrypt_ms = 0.0;
        double decrypted_val = 0.0;
        bool auth_granted = false;
        const size_t len = vault.enrolled_plaintext_ref.size();

        if (vrep.verified) {
            decrypt_invoked = true;
            auto td0 = std::chrono::steady_clock::now();
            Plaintext pt_res;
            g_state.cc->Decrypt(vault.ckks_keys.secretKey, ct_out, &pt_res);
            pt_res->SetLength(len);
            auto vals = pt_res->GetRealPackedValue();
            auto td1 = std::chrono::steady_clock::now();
            decrypt_ms = std::chrono::duration<double, std::milli>(td1 - td0).count();
            for (size_t i = 0; i < len; ++i) decrypted_val += vals[i];
            auth_granted = (circuit == CircuitKind::SquaredDiff) ? (decrypted_val <= threshold)
                                                                 : (decrypted_val >= threshold);
        }

        std::ostringstream oss;
        oss << std::fixed << std::setprecision(6)
            << "{"
            << "\"ok\":true,"
            << "\"user_id\":\"" << json_escape(user_id) << "\","
            << "\"dataset_id_session\":\"" << json_escape(d_session) << "\","
            << "\"circuit_mode\":\"" << json_escape(circuit_str) << "\","
            << "\"hal_verified\":" << (vrep.verified ? "true" : "false") << ","
            << "\"hal_reason\":\"" << json_escape(vrep.reason) << "\","
            << "\"hal_limbs_checked\":" << vrep.limbs_checked << ","
            << "\"hal_parallel_reps\":" << vrep.parallel_reps << ","
            << "\"hal_slots_per_limb\":" << vrep.slots_per_limb << ","
            << "\"hal_poly_components_checked\":3,"
            << "\"hal_total_checks\":" << (vrep.limbs_checked * vrep.parallel_reps * vrep.slots_per_limb * 3) << ","
            << "\"hal_soundness_bits\":" << std::setprecision(2) << vrep.soundness_bits << ","
            << "\"decrypt_invoked\":" << (decrypt_invoked ? "true" : "false") << ","
            << "\"auth_granted\":" << (auth_granted ? "true" : "false") << ","
            << "\"threshold\":" << std::setprecision(6) << threshold << ","
            << "\"ckks_decrypted_score\":" << std::setprecision(12) << (decrypt_invoked ? decrypted_val : -1.0) << ","
            << "\"deserialize_ms\":" << std::setprecision(3) << std::chrono::duration<double, std::milli>(t1 - t0).count() << ","
            << "\"client_hal_verify_ms\":" << vrep.verify_ms << ","
            << "\"client_ckks_decrypt_ms\":" << decrypt_ms
            << "}";
        return dup_string(oss.str());
    } catch (const std::exception& e) {
        return dup_string(std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}");
    }
}

}  // extern "C"
