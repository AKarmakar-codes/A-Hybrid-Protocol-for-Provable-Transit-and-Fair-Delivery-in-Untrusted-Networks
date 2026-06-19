find_package(OpenSSL REQUIRED)

build_exec(
    EXECNAME hybrid-crypto-protocol
    EXECNAME_PREFIX scratch_hybrid-crypto_
    SOURCE_FILES hybrid-crypto-protocol.cc
    LIBRARIES_TO_LINK ${ns3-libs} OpenSSL::Crypto
    EXECUTABLE_DIRECTORY_PATH ${CMAKE_OUTPUT_DIRECTORY}/scratch/hybrid-crypto
)
