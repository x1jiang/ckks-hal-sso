cmake_minimum_required(VERSION 3.16)
project(ckks_hal_sso_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED OPENFHE_ROOT)
    set(OPENFHE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/openfhe_install")
endif()

include_directories(
    "${OPENFHE_ROOT}/include/openfhe"
    "${OPENFHE_ROOT}/include/openfhe/core"
    "${OPENFHE_ROOT}/include/openfhe/pke"
    "${OPENFHE_ROOT}/include/openfhe/binfhe"
    "${OPENFHE_ROOT}/include/openfhe/third-party/include"
)

link_directories("${OPENFHE_ROOT}/lib")

set(EXTRA_CRYPTO_LIBS "")
if(NOT APPLE)
    find_package(OpenSSL REQUIRED)
    list(APPEND EXTRA_CRYPTO_LIBS OpenSSL::Crypto)
endif()

add_library(ckks_hal SHARED ckks_hal_engine.cpp)
target_link_libraries(ckks_hal OPENFHEpke OPENFHEcore ${EXTRA_CRYPTO_LIBS})
set_target_properties(ckks_hal PROPERTIES
    BUILD_RPATH "${OPENFHE_ROOT}/lib"
    INSTALL_RPATH "${OPENFHE_ROOT}/lib"
)

add_executable(ckks_hal_test ckks_hal_test.cpp)
target_link_libraries(ckks_hal_test ckks_hal OPENFHEpke OPENFHEcore ${EXTRA_CRYPTO_LIBS})
set_target_properties(ckks_hal_test PROPERTIES
    BUILD_RPATH "${OPENFHE_ROOT}/lib;${CMAKE_CURRENT_BINARY_DIR}"
)
