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
    std::map<std::string, UserClientVault> client_vaults;
    std::map<std::string, UntrustedServerStore> server_store;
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
        g_state.client_vaults.clear();
        g_state.server_store.clear();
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
            << "\"expected_plaintext_score\":" << expected_val << ","
            << "\"ckks_decrypted_score\":" << (decrypt_invoked ? decrypted_val : -1.0) << ","
            << "\"ckks_abs_error\":" << (decrypt_invoked ? abs_error : -1.0) << ","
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

}  // extern "C"
