cmake_minimum_required(VERSION 3.20)
project(rdp-pubkey C CXX)

# LSASS and LogonUI load these by name, with nothing of ours on their DLL search path: the CRT
# goes in statically (clang's GNU driver, targeting msvc)
add_compile_options(-fms-runtime-lib=static)
# but the UCRT, part of Windows, dynamically: libressl is built against it as a DLL (the "hybrid
# CRT", static vcruntime with ucrtbase.dll)
add_link_options(LINKER:/nodefaultlib:libucrt.lib LINKER:/defaultlib:ucrt.lib)

find_path(LIBRESSL_INCLUDE openssl/curve25519.h REQUIRED)
find_library(LIBRESSL_CRYPTO NAMES crypto libcrypto REQUIRED)

add_library(sshsig STATIC src/sshsig.c)
target_include_directories(sshsig PUBLIC ${LIBRESSL_INCLUDE})
target_link_libraries(sshsig PUBLIC ${LIBRESSL_CRYPTO} bcrypt ws2_32)

add_library(rdppk-ap SHARED src/ap.c src/check.c)
target_link_libraries(rdppk-ap PRIVATE sshsig netapi32 advapi32)

add_library(rdppk-cp SHARED src/cp.cpp src/cp.def)
target_include_directories(rdppk-cp PRIVATE ${LIBRESSL_INCLUDE})
target_link_libraries(rdppk-cp PRIVATE secur32 credui shlwapi ole32 advapi32)

# the NEGOEX go/no-go probe and its test
add_library(rdppk-negoex SHARED src/negoex.c)
add_executable(rdppk-negotest src/negotest.c)
target_link_libraries(rdppk-negotest PRIVATE secur32)
target_link_options(rdppk-negotest PRIVATE -municode)

add_executable(rdppk-lsatest src/lsatest.c)
target_link_libraries(rdppk-lsatest PRIVATE secur32 advapi32)

install(TARGETS rdppk-ap rdppk-cp rdppk-lsatest rdppk-negoex rdppk-negotest RUNTIME DESTINATION bin)
