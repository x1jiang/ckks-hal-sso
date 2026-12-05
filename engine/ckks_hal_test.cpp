#include <cassert>
#include <cmath>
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
void ckks_hal_free_str(char* ptr);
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

    std::cout << "ALL 11 C++ OPENFHE-CKKS + HARDENED HAL SECURITY TESTS PASSED!\n";
    return 0;
}
