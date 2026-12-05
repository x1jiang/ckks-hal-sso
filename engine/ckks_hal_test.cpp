#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

extern "C" {
char* ckks_hal_init(int quantum_security);
char* ckks_hal_enroll(const char* user_id, const char* dataset_id_enroll, const double* vec, int len);
char* ckks_hal_auth_eval(const char* user_id,
                         const char* dataset_id_session,
                         const double* probe_vec,
                         int len,
                         const char* circuit_mode,
                         const char* tamper_mode,
                         double threshold);
char* ckks_hal_client_enroll_wire(const char* user_id,
                                  const char* dataset_id_enroll,
                                  const double* vec,
                                  int len);
char* ckks_hal_cloud_store_enrolled(const char* user_id,
                                    const char* ct_base_b64,
                                    const char* tag_base_b64);
char* ckks_hal_client_prepare_probe_wire(const char* user_id,
                                         const char* dataset_id_session,
                                         const double* probe_vec,
                                         int len);
char* ckks_hal_cloud_eval_wire(const char* user_id,
                               const char* circuit_mode,
                               const char* tamper_mode,
                               const char* ct_now_b64,
                               const char* tag_now_b64);
char* ckks_hal_client_verify_decrypt_wire(const char* user_id,
                                          const char* dataset_id_session,
                                          const char* circuit_mode,
                                          double threshold,
                                          const char* ct_out_b64,
                                          const char* tag_out_b64);
void ckks_hal_free_str(char* ptr);
}

static std::string extract_json_str(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\":\"";
    auto pos = json.find(needle);
    if (pos == std::string::npos) {
        std::cerr << "[FAIL] Missing JSON key `" << key << "`\n";
        std::exit(1);
    }
    pos += needle.size();
    auto end = json.find('"', pos);
    if (end == std::string::npos) {
        std::cerr << "[FAIL] Unterminated JSON string for `" << key << "`\n";
        std::exit(1);
    }
    return json.substr(pos, end - pos);
}

static std::string take(char* p) {
    std::string s(p);
    ckks_hal_free_str(p);
    return s;
}

static void expect_contains(const std::string& json, const std::string& needle, const char* test_name) {
    if (json.find(needle) == std::string::npos) {
        std::cerr << "[FAIL] " << test_name << ": expected `" << needle << "` in:\n" << json << "\n";
        std::exit(1);
    }
}

int main() {
    std::cout << "=== 1. Initialize OpenFHE CKKSRNS (HEStd_128_quantum) ===\n";
    auto init_res = take(ckks_hal_init(1));
    std::cout << init_res << "\n\n";
    expect_contains(init_res, "\"ok\":true", "init");
    expect_contains(init_res, "\"meets_he_std_128_quantum\":true", "he_std_128_quantum");
    expect_contains(init_res, "\"meets_he_std_128_classic\":true", "he_std_128_classic");

    // 16-d normalized context feature vector
    std::vector<double> enrolled = {
        0.31, -0.22, 0.44, 0.12, -0.19, 0.28, -0.35, 0.09,
        0.25, -0.14, 0.33, -0.27, 0.18, 0.21, -0.11, 0.29
    };
    double norm = 0.0;
    for (double v : enrolled) norm += v * v;
    norm = std::sqrt(norm);
    for (double& v : enrolled) v /= norm;

    std::cout << "=== 2. Enroll User (Alice) ===\n";
    auto enroll_res = take(ckks_hal_enroll("alice", "D_ENROLL_ALICE_001", enrolled.data(), static_cast<int>(enrolled.size())));
    std::cout << enroll_res << "\n\n";
    expect_contains(enroll_res, "\"ok\":true", "enroll");

    // Honest slightly noisy context probe from Alice
    std::vector<double> probe_match = enrolled;
    probe_match[0] += 0.02;
    probe_match[3] -= 0.015;

    std::cout << "=== 3. Honest Auth (SquaredDiff, Match) ===\n";
    auto honest_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_001", probe_match.data(), static_cast<int>(probe_match.size()),
        "squared_diff", "none", 0.15));
    std::cout << honest_res << "\n\n";
    expect_contains(honest_res, "\"hal_verified\":true", "honest_verify");
    expect_contains(honest_res, "\"hal_poly_components_checked\":3", "honest_3_polys");
    expect_contains(honest_res, "\"hal_total_checks\":294912", "honest_294912_checks");
    expect_contains(honest_res, "\"decrypt_invoked\":true", "honest_decrypt");
    expect_contains(honest_res, "\"auth_granted\":true", "honest_grant");

    std::cout << "=== 4. Honest Auth (DotProduct, Match) ===\n";
    auto dot_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_002", probe_match.data(), static_cast<int>(probe_match.size()),
        "dot_product", "none", 0.85));
    std::cout << dot_res << "\n\n";
    expect_contains(dot_res, "\"hal_verified\":true", "dot_verify");
    expect_contains(dot_res, "\"auth_granted\":true", "dot_grant");

    // Impostor probe (orthogonal/distant)
    std::vector<double> impostor(enrolled.size(), 0.0);
    for (size_t i = 0; i < enrolled.size(); ++i) impostor[i] = -enrolled[i];

    std::cout << "=== 5. Honest Impostor Rejection ===\n";
    auto imp_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_003", impostor.data(), static_cast<int>(impostor.size()),
        "squared_diff", "none", 0.15));
    std::cout << imp_res << "\n\n";
    expect_contains(imp_res, "\"hal_verified\":true", "impostor_verify");
    expect_contains(imp_res, "\"auth_granted\":false", "impostor_reject");

    std::cout << "=== 6. Attack Test: 1-Bit Ciphertext Flip (Verify-Before-Decrypt) ===\n";
    auto flip_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_004", probe_match.data(), static_cast<int>(probe_match.size()),
        "squared_diff", "bitflip_ciphertext", 0.15));
    std::cout << flip_res << "\n\n";
    expect_contains(flip_res, "\"hal_verified\":false", "bitflip_reject");
    expect_contains(flip_res, "\"decrypt_invoked\":false", "bitflip_no_decrypt");

    std::cout << "=== 7. Attack Test: Malicious Server Forges Zero Score for Impostor ===\n";
    auto forge_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_005", impostor.data(), static_cast<int>(impostor.size()),
        "squared_diff", "forge_score_zero", 0.15));
    std::cout << forge_res << "\n\n";
    expect_contains(forge_res, "\"hal_verified\":false", "forge_reject");
    expect_contains(forge_res, "\"decrypt_invoked\":false", "forge_no_decrypt");

    std::cout << "=== 8. Attack Test: Replay Earlier SSO Session ===\n";
    auto replay_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_006", impostor.data(), static_cast<int>(impostor.size()),
        "squared_diff", "replay_session", 0.15));
    std::cout << replay_res << "\n\n";
    expect_contains(replay_res, "\"hal_verified\":false", "replay_reject");
    expect_contains(replay_res, "\"decrypt_invoked\":false", "replay_no_decrypt");

    std::cout << "=== 9. Attack Test: Tamper HAL Tag ===\n";
    auto tag_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_007", probe_match.data(), static_cast<int>(probe_match.size()),
        "squared_diff", "tamper_tag", 0.15));
    std::cout << tag_res << "\n\n";
    expect_contains(tag_res, "\"hal_verified\":false", "tag_reject");
    expect_contains(tag_res, "\"decrypt_invoked\":false", "tag_no_decrypt");

    std::cout << "=== 10. Attack Test: 1-Bit Flip on Second Ciphertext Polynomial (c1) ===\n";
    auto flip_c1_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_008", probe_match.data(), static_cast<int>(probe_match.size()),
        "squared_diff", "bitflip_c1", 0.15));
    std::cout << flip_c1_res << "\n\n";
    expect_contains(flip_c1_res, "\"hal_verified\":false", "bitflip_c1_reject");
    expect_contains(flip_c1_res, "\"decrypt_invoked\":false", "bitflip_c1_no_decrypt");

    std::cout << "=== 11. Attack Test: 1-Bit Flip on Third Ciphertext Polynomial (c2) ===\n";
    auto flip_c2_res = take(ckks_hal_auth_eval(
        "alice", "D_SESSION_JTI_009", probe_match.data(), static_cast<int>(probe_match.size()),
        "squared_diff", "bitflip_c2", 0.15));
    std::cout << flip_c2_res << "\n\n";
    expect_contains(flip_c2_res, "\"hal_verified\":false", "bitflip_c2_reject");
    expect_contains(flip_c2_res, "\"decrypt_invoked\":false", "bitflip_c2_no_decrypt");

    std::cout << "=== 12. Wire-Split Client-Cloud Honest Auth (SquaredDiff + DotProduct) ===\n";
    auto w_enroll = take(ckks_hal_client_enroll_wire("bob_wire", "D_ENROLL_BOB_WIRE", enrolled.data(), static_cast<int>(enrolled.size())));
    expect_contains(w_enroll, "\"ok\":true", "wire_enroll");
    std::string ct_base_b64 = extract_json_str(w_enroll, "ct_base_b64");
    std::string tag_base_b64 = extract_json_str(w_enroll, "tag_base_b64");

    auto w_store = take(ckks_hal_cloud_store_enrolled("bob_wire", ct_base_b64.c_str(), tag_base_b64.c_str()));
    std::cout << "Cloud store: " << w_store << "\n";
    expect_contains(w_store, "\"ok\":true", "wire_cloud_store");
    expect_contains(w_store, "\"cloud_holds_secret_keys\":false", "wire_zero_keys");

    auto w_probe = take(ckks_hal_client_prepare_probe_wire("bob_wire", "D_WIRE_SESSION_001", probe_match.data(), static_cast<int>(probe_match.size())));
    expect_contains(w_probe, "\"ok\":true", "wire_probe");
    std::string ct_now_b64 = extract_json_str(w_probe, "ct_now_b64");
    std::string tag_now_b64 = extract_json_str(w_probe, "tag_now_b64");

    auto w_eval = take(ckks_hal_cloud_eval_wire("bob_wire", "squared_diff", "none", ct_now_b64.c_str(), tag_now_b64.c_str()));
    expect_contains(w_eval, "\"ok\":true", "wire_cloud_eval");
    expect_contains(w_eval, "\"cloud_holds_secret_keys\":false", "wire_eval_zero_keys");
    std::string ct_out_b64 = extract_json_str(w_eval, "ct_out_b64");
    std::string tag_out_b64 = extract_json_str(w_eval, "tag_out_b64");

    auto w_ver = take(ckks_hal_client_verify_decrypt_wire("bob_wire", "D_WIRE_SESSION_001", "squared_diff", 0.15, ct_out_b64.c_str(), tag_out_b64.c_str()));
    std::cout << "Client verify/decrypt (squared_diff): " << w_ver << "\n";
    expect_contains(w_ver, "\"hal_verified\":true", "wire_ver_ok");
    expect_contains(w_ver, "\"hal_total_checks\":294912", "wire_ver_294912");
    expect_contains(w_ver, "\"decrypt_invoked\":true", "wire_dec_ok");
    expect_contains(w_ver, "\"auth_granted\":true", "wire_grant_ok");

    auto w_eval_dp = take(ckks_hal_cloud_eval_wire("bob_wire", "dot_product", "none", ct_now_b64.c_str(), tag_now_b64.c_str()));
    expect_contains(w_eval_dp, "\"ok\":true", "wire_eval_dp");
    auto w_ver_dp = take(ckks_hal_client_verify_decrypt_wire(
        "bob_wire", "D_WIRE_SESSION_001", "dot_product", 0.85,
        extract_json_str(w_eval_dp, "ct_out_b64").c_str(),
        extract_json_str(w_eval_dp, "tag_out_b64").c_str()));
    std::cout << "Client verify/decrypt (dot_product): " << w_ver_dp << "\n";
    expect_contains(w_ver_dp, "\"hal_verified\":true", "wire_dp_ok");
    expect_contains(w_ver_dp, "\"auth_granted\":true", "wire_dp_grant");

    std::cout << "\n=== 13. Wire-Split Tamper Matrix (c0, c1, c2, forge_score_zero, tamper_tag, replay_session) ===\n";
    for (const char* mode : {"bitflip_c0", "bitflip_c1", "bitflip_c2", "forge_score_zero", "tamper_tag", "replay_session"}) {
        auto ev = take(ckks_hal_cloud_eval_wire("bob_wire", "squared_diff", mode, ct_now_b64.c_str(), tag_now_b64.c_str()));
        expect_contains(ev, "\"ok\":true", mode);
        auto vr = take(ckks_hal_client_verify_decrypt_wire(
            "bob_wire", "D_WIRE_SESSION_001", "squared_diff", 0.15,
            extract_json_str(ev, "ct_out_b64").c_str(),
            extract_json_str(ev, "tag_out_b64").c_str()));
        std::cout << "Wire tamper [" << mode << "] -> " << vr << "\n";
        expect_contains(vr, "\"hal_verified\":false", mode);
        expect_contains(vr, "\"decrypt_invoked\":false", mode);
        expect_contains(vr, "\"auth_granted\":false", mode);
    }

    std::cout << "\n=== 14. Wire-Split Malformed Payload Hardening (Degree Mismatch + Trailing Bytes) ===\n";
    // Passing a degree-2 ciphertext (ct_out_b64) where a fresh degree-1 ciphertext is required must fail
    auto bad_deg = take(ckks_hal_cloud_store_enrolled("bob_bad_deg", ct_out_b64.c_str(), tag_base_b64.c_str()));
    std::cout << "Degree mismatch -> " << bad_deg << "\n";
    expect_contains(bad_deg, "\"ok\":false", "wire_bad_degree");
    // Trailing garbage bytes appended to a valid payload must fail
    std::string padded_ct = ct_base_b64 + "AAAA";
    auto bad_trail = take(ckks_hal_cloud_store_enrolled("bob_bad_trail", padded_ct.c_str(), tag_base_b64.c_str()));
    std::cout << "Trailing bytes -> " << bad_trail << "\n";
    expect_contains(bad_trail, "\"ok\":false", "wire_trailing_bytes");

    std::cout << "\n=== 15. Wire-Split Metadata Tampering (Spoofed Scale/Slots Blocked Before Decrypt) ===\n";
    // Tamper with the CKCT header bytes (offset 28..35 = double scale) on a valid evaluated ciphertext
    // while leaving all RNS polynomial coefficients and the HAL tag completely intact.
    // Base64 decode/mutate/re-encode helper inline for offset 28 (scale f64).
    auto b64_dec_test = [](const std::string& in) {
        std::vector<uint8_t> out;
        int val = 0, valb = -8;
        for (unsigned char c : in) {
            if (c == '=' || c == '\r' || c == '\n') continue;
            int d = -1;
            if (c >= 'A' && c <= 'Z') d = c - 'A';
            else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
            else if (c >= '0' && c <= '9') d = c - '0' + 52;
            else if (c == '+') d = 62;
            else if (c == '/') d = 63;
            val = (val << 6) + d;
            valb += 6;
            if (valb >= 0) {
                out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
                valb -= 8;
            }
        }
        return out;
    };
    auto b64_enc_test = [](const std::vector<uint8_t>& in) {
        static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        int val = 0, valb = -6;
        for (uint8_t c : in) {
            val = (val << 8) + c;
            valb += 8;
            while (valb >= 0) {
                out.push_back(tbl[(val >> valb) & 0x3F]);
                valb -= 6;
            }
        }
        if (valb > -6) out.push_back(tbl[((val << 8) >> (valb + 8)) & 0x3F]);
        while (out.size() % 4) out.push_back('=');
        return out;
    };
    auto raw_out = b64_dec_test(ct_out_b64);
    // Flip a byte in the IEEE-754 scale field (bytes 28..35 of CKCT header)
    raw_out[34] ^= 0x01;
    std::string spoofed_scale_ct = b64_enc_test(raw_out);
    auto bad_meta = take(ckks_hal_client_verify_decrypt_wire(
        "bob_wire", "D_WIRE_SESSION_001", "squared_diff",
        0.15, spoofed_scale_ct.c_str(), tag_out_b64.c_str()));
    std::cout << "Spoofed scale metadata -> " << bad_meta << "\n";
    expect_contains(bad_meta, "\"ok\":false", "wire_spoofed_scale_rejected");
    expect_contains(bad_meta, "wire metadata mismatch", "wire_spoofed_scale_reason");

    std::cout << "\nALL 15 C++ OPENFHE-CKKS + HARDENED HAL + WIRE-SPLIT SECURITY TESTS PASSED!\n";
    return 0;
}
