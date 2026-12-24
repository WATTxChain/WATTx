# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(AddWindowsResources)

configure_file(${PROJECT_SOURCE_DIR}/cmake/bitcoin-build-config.h.in bitcoin-build-config.h USE_SOURCE_PERMISSIONS @ONLY)
include_directories(${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/libff/libff)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/evmone/evmc/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/evmone/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/evmone/lib)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/eth_client)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/eth_client/utils)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/eth_client/utils/ethash/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/eth_client/utils/libscrypt)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/leveldb/include)

#=============================
# Subprojects
#=============================
# Add blst library
add_subdirectory(blst)

# Add RandomX library for ASIC-resistant PoW mining
message("")
message("Configuring RandomX library...")
set(RANDOMX_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(randomx EXCLUDE_FROM_ALL)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/randomx/src)

# Subprojects include subdirectories that do or could have tests
# and/or benchmark binaries, such as all subtrees and univalue.
# These need to be included before CMAKE_*_OUTPUT_DIRECTORY variables
# are set, so output locations of subproject tests and libraries are
# not overridden.
include(../cmake/crc32c.cmake)
include(../cmake/leveldb.cmake)
include(../cmake/minisketch.cmake)
include(ExternalProject)
add_subdirectory(univalue)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DQTUM_BUILD -DETH_FATDB=1")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DQTUM_BUILD -DETH_FATDB=1")
#=============================
# secp256k1 subtree
#=============================
message("")
message("Configuring secp256k1 subtree...")
set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_ECDH ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
if(NOT BUILD_TESTS)
  # Always skip the ctime tests, if we are building no other tests.
  # Otherwise, they are built if Valgrind is available. See SECP256K1_VALGRIND.
  set(SECP256K1_BUILD_CTIME_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
endif()
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
include(GetTargetInterface)
# -fsanitize and related flags apply to both C++ and C,
# so we can pass them down to libsecp256k1 as CFLAGS and LDFLAGS.
get_target_interface(SECP256K1_APPEND_CFLAGS "" sanitize_interface COMPILE_OPTIONS)
string(STRIP "${SECP256K1_APPEND_CFLAGS} ${APPEND_CPPFLAGS}" SECP256K1_APPEND_CFLAGS)
string(STRIP "${SECP256K1_APPEND_CFLAGS} ${APPEND_CFLAGS}" SECP256K1_APPEND_CFLAGS)
set(SECP256K1_APPEND_CFLAGS ${SECP256K1_APPEND_CFLAGS} CACHE STRING "" FORCE)
get_target_interface(SECP256K1_APPEND_LDFLAGS "" sanitize_interface LINK_OPTIONS)
string(STRIP "${SECP256K1_APPEND_LDFLAGS} ${APPEND_LDFLAGS}" SECP256K1_APPEND_LDFLAGS)
set(SECP256K1_APPEND_LDFLAGS ${SECP256K1_APPEND_LDFLAGS} CACHE STRING "" FORCE)
# We want to build libsecp256k1 with the most tested RelWithDebInfo configuration.
enable_language(C)
foreach(config IN LISTS CMAKE_BUILD_TYPE CMAKE_CONFIGURATION_TYPES)
  if(config STREQUAL "")
    continue()
  endif()
  string(TOUPPER "${config}" config)
  set(CMAKE_C_FLAGS_${config} "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
endforeach()
# If the CFLAGS environment variable is defined during building depends
# and configuring this build system, its content might be duplicated.
if(DEFINED ENV{CFLAGS})
  deduplicate_flags(CMAKE_C_FLAGS)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS OFF)
add_subdirectory(secp256k1)
set_target_properties(secp256k1 PROPERTIES
  EXCLUDE_FROM_ALL TRUE
)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Set top-level target output locations.
if(NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/bin)
endif()
if(NOT CMAKE_LIBRARY_OUTPUT_DIRECTORY)
  set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)
endif()
if(NOT CMAKE_ARCHIVE_OUTPUT_DIRECTORY)
  set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)
endif()

add_custom_target(generate_build_info
  BYPRODUCTS ${PROJECT_BINARY_DIR}/src/bitcoin-build-info.h
  COMMAND ${CMAKE_COMMAND} -DBUILD_INFO_HEADER_PATH=${PROJECT_BINARY_DIR}/src/bitcoin-build-info.h -DSOURCE_DIR=${PROJECT_SOURCE_DIR} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateBuildInfo.cmake
  COMMENT "Generating bitcoin-build-info.h"
  VERBATIM
)
add_library(bitcoin_clientversion STATIC EXCLUDE_FROM_ALL
  clientversion.cpp
)
target_link_libraries(bitcoin_clientversion
  PRIVATE
    core_interface
)
add_dependencies(bitcoin_clientversion generate_build_info)

# libscrypt library for Scrypt hashing (used by X25X and eth_client)
add_library(libscrypt STATIC EXCLUDE_FROM_ALL
  eth_client/utils/libscrypt/b64.c
  eth_client/utils/libscrypt/crypto-mcf.c
  eth_client/utils/libscrypt/crypto-scrypt-saltgen.c
  eth_client/utils/libscrypt/crypto_scrypt-check.c
  eth_client/utils/libscrypt/crypto_scrypt-hash.c
  eth_client/utils/libscrypt/crypto_scrypt-hexconvert.c
  eth_client/utils/libscrypt/crypto_scrypt-nosse.c
  eth_client/utils/libscrypt/sha256.c
  eth_client/utils/libscrypt/slowequals.c
)
target_include_directories(libscrypt PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/eth_client/utils/libscrypt)

# WATTx Mining library (RandomX miner, X25X miner)
# Must be before crypto since crypto depends on it
add_subdirectory(mining)

add_subdirectory(crypto)
add_subdirectory(util)
add_subdirectory(trust)
add_subdirectory(validators)
add_subdirectory(privacy)
add_subdirectory(messaging)
if(WITH_MULTIPROCESS)
  add_subdirectory(ipc)
endif()

# X25X multi-algorithm mining dependencies
# GMP/MPFR removed - was for Gapcoin which has been replaced by X25X

add_library(bitcoin_consensus STATIC EXCLUDE_FROM_ALL
  arith_uint256.cpp
  auxpow/auxpow.cpp
  consensus/auxpow_validation.cpp
  consensus/consensus.cpp
  consensus/randomx_pow.cpp
  consensus/merkle.cpp
  consensus/tx_check.cpp
  hash.cpp
  primitives/block.cpp
  primitives/transaction.cpp
  pubkey.cpp
  script/interpreter.cpp
  script/script.cpp
  script/script_error.cpp
  uint256.cpp
)
target_link_libraries(bitcoin_consensus
  PRIVATE
    core_interface
    bitcoin_crypto
    secp256k1
)

# Link RandomX for ASIC-resistant PoW mining
target_link_libraries(bitcoin_consensus PRIVATE randomx)
message(STATUS "RandomX PoW enabled for WATTx mining")

if(WITH_ZMQ)
  add_subdirectory(zmq)
endif()

# Add cryptopp library
add_subdirectory(cryptopp)

# Add libff library
cmake_policy(PUSH)
set(WITH_PROCPS OFF CACHE BOOL "" FORCE)
set(IS_LIBFF_PARENT OFF CACHE BOOL "" FORCE)
set(USE_ASM OFF CACHE BOOL "" FORCE)
set(CURVE ALT_BN128 CACHE STRING "" FORCE)
add_subdirectory(libff)
cmake_policy(POP)

# Add ethash library
add_library(ethash STATIC EXCLUDE_FROM_ALL
  eth_client/utils/ethash/lib/ethash/ethash.cpp
  eth_client/utils/ethash/lib/ethash/primes.c
  eth_client/utils/ethash/lib/global_context/global_context.cpp
  eth_client/utils/ethash/lib/keccak/keccak.c
)

# Add evmone library
add_library(evmone STATIC EXCLUDE_FROM_ALL
  evmone/evmc/lib/instructions/instruction_metrics.c
  evmone/evmc/lib/instructions/instruction_names.c
  evmone/lib/evmone/advanced_analysis.cpp
  evmone/lib/evmone/advanced_execution.cpp
  evmone/lib/evmone/advanced_instructions.cpp
  evmone/lib/evmone/baseline_analysis.cpp
  evmone/lib/evmone/baseline_execution.cpp
  evmone/lib/evmone/baseline_instruction_table.cpp
  evmone/lib/evmone/delegation.cpp
  evmone/lib/evmone/eof.cpp
  evmone/lib/evmone/instructions_calls.cpp
  evmone/lib/evmone/instructions_storage.cpp
  evmone/lib/evmone/tracing.cpp
  evmone/lib/evmone/vm.cpp
  evmone/lib/evmone_precompiles/blake2b.cpp
  evmone/lib/evmone_precompiles/bls.cpp
  evmone/lib/evmone_precompiles/bn254.cpp
  evmone/lib/evmone_precompiles/kzg.cpp
  evmone/lib/evmone_precompiles/ripemd160.cpp
  evmone/lib/evmone_precompiles/secp256k1.cpp
  evmone/lib/evmone_precompiles/sha256.cpp
  evmone/lib/evmone_precompiles/pairing/bn254/pairing.cpp
)
target_link_libraries(evmone PRIVATE blst ethash)
target_compile_definitions(evmone PRIVATE PROJECT_VERSION="\\\"0.16.0\\\"")

# Home for common functionality shared by different executables and libraries.
# Similar to `bitcoin_util` library, but higher-level.
add_library(bitcoin_common STATIC EXCLUDE_FROM_ALL
  addresstype.cpp
  base58.cpp
  bech32.cpp
  chain.cpp
  chainparams.cpp
  chainparamsbase.cpp
  coins.cpp
  common/args.cpp
  common/bloom.cpp
  common/config.cpp
  common/init.cpp
  common/interfaces.cpp
  common/messages.cpp
  common/netif.cpp
  common/pcp.cpp
  common/run_command.cpp
  common/settings.cpp
  common/signmessage.cpp
  common/system.cpp
  common/url.cpp
  compressor.cpp
  core_read.cpp
  core_write.cpp
  deploymentinfo.cpp
  external_signer.cpp
  init/common.cpp
  kernel/chainparams.cpp
  key.cpp
  key_io.cpp
  merkleblock.cpp
  net_permissions.cpp
  net_types.cpp
  netaddress.cpp
  netbase.cpp
  outputtype.cpp
  policy/feerate.cpp
  policy/policy.cpp
  pow.cpp
  protocol.cpp
  psbt.cpp
  pos.cpp
  pos_utxo_tracker.cpp
  rpc/rawtransaction_util.cpp
  rpc/request.cpp
  rpc/util.cpp
  rpc/contract_util.cpp
  scheduler.cpp
  script/descriptor.cpp
  script/miniscript.cpp
  script/parsing.cpp
  script/sign.cpp
  script/signingprovider.cpp
  script/solver.cpp
  qtum/qtumutils.cpp
  qtum/qtumDGP.cpp
  qtum/qtumtoken.cpp
  qtum/qtumdelegation.cpp
  qtum/delegationutils.cpp
  util/contractabi.cpp
  util/tokenstr.cpp
  eth_client/libdevcore/Address.cpp
  eth_client/libdevcore/Common.cpp
  eth_client/libdevcore/CommonData.cpp
  eth_client/libdevcore/CommonIO.cpp
  eth_client/libdevcore/DBFactory.cpp
  eth_client/libdevcore/FileSystem.cpp
  eth_client/libdevcore/FixedHash.cpp
  eth_client/libdevcore/JsonUtils.cpp
  eth_client/libdevcore/LevelDB.cpp
  eth_client/libdevcore/Log.cpp
  eth_client/libdevcore/OverlayDB.cpp
  eth_client/libdevcore/RLP.cpp
  eth_client/libdevcore/SHA3.cpp
  eth_client/libdevcore/StateCacheDB.cpp
  eth_client/libdevcore/TrieCommon.cpp
  eth_client/libdevcore/TrieHash.cpp
  eth_client/libdevcrypto/Blake2.cpp
  eth_client/libdevcrypto/Common.cpp
  eth_client/libdevcrypto/CryptoPP.cpp
  eth_client/libdevcrypto/Hash.cpp
  eth_client/libdevcrypto/LibBls.cpp
  eth_client/libdevcrypto/LibSnark.cpp
  eth_client/libdevcrypto/LibKzg.cpp
  eth_client/libethashseal/GenesisInfo.cpp
  eth_client/libethashseal/genesis/qtumNetwork.cpp
  eth_client/libethcore/BlockHeader.cpp
  eth_client/libethcore/ChainOperationParams.cpp
  eth_client/libethcore/Common.cpp
  eth_client/libethcore/EVMSchedule.cpp
  eth_client/libethcore/LogEntry.cpp
  eth_client/libethcore/Precompiled.cpp
  eth_client/libethcore/SealEngine.cpp
  eth_client/libethcore/TransactionBase.cpp
  eth_client/libethereum/Account.cpp
  eth_client/libethereum/ChainParams.cpp
  eth_client/libethereum/DatabasePaths.cpp
  eth_client/libethereum/Executive.cpp
  eth_client/libethereum/ExtVM.cpp
  eth_client/libethereum/State.cpp
  eth_client/libethereum/Transaction.cpp
  eth_client/libethereum/TransactionReceipt.cpp
  eth_client/libethereum/ValidationSchemes.cpp
  eth_client/libevm/EVMC.cpp
  eth_client/libevm/ExtVMFace.cpp
  eth_client/libevm/VMFactory.cpp
  eth_client/utils/json_spirit/json_spirit_reader.cpp
  eth_client/utils/json_spirit/json_spirit_value.cpp
  eth_client/utils/json_spirit/json_spirit_writer.cpp
  eth_client/utils/libscrypt/b64.c
  eth_client/utils/libscrypt/crypto-mcf.c
  eth_client/utils/libscrypt/crypto-scrypt-saltgen.c
  eth_client/utils/libscrypt/crypto_scrypt-check.c
  eth_client/utils/libscrypt/crypto_scrypt-hash.c
  eth_client/utils/libscrypt/crypto_scrypt-hexconvert.c
  eth_client/utils/libscrypt/crypto_scrypt-nosse.c
  eth_client/utils/libscrypt/sha256.c
  eth_client/utils/libscrypt/slowequals.c
)

link_directories(${CMAKE_BINARY_DIR}/lib)
target_link_libraries(bitcoin_common
  PRIVATE
    core_interface
    bitcoin_consensus
    bitcoin_util
    univalue
    secp256k1
    Boost::headers
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    $<$<PLATFORM_ID:Windows>:ws2_32>
    leveldb
    ff
    cryptopp
    Boost::filesystem
    Boost::program_options
    Boost::thread
    evmone
    OpenSSL::SSL
    OpenSSL::Crypto
)

include(InstallBinaryComponent)

if(ENABLE_WALLET)
  add_subdirectory(wallet)

  if(BUILD_WALLET_TOOL)
    add_executable(wattx-wallet
      bitcoin-wallet.cpp
      init/bitcoin-wallet.cpp
      wallet/wallettool.cpp
    )
    add_windows_resources(wattx-wallet bitcoin-wallet-res.rc)
    target_link_libraries(wattx-wallet
      core_interface
      bitcoin_wallet
      bitcoin_common
      bitcoin_util
      wattx_mining
      libscrypt
      randomx
      leveldb
      Boost::headers
    )
    install_binary_component(wattx-wallet HAS_MANPAGE)
  endif()
endif()


# P2P and RPC server functionality used by `bitcoind` and `bitcoin-qt` executables.
add_library(bitcoin_node STATIC EXCLUDE_FROM_ALL
  addrdb.cpp
  addrman.cpp
  banman.cpp
  bip324.cpp
  blockencodings.cpp
  blockfilter.cpp
  consensus/tx_verify.cpp
  dbwrapper.cpp
  deploymentstatus.cpp
  flatfile.cpp
  headerssync.cpp
  httprpc.cpp
  httpserver.cpp
  i2p.cpp
  index/base.cpp
  index/blockfilterindex.cpp
  index/coinstatsindex.cpp
  index/txindex.cpp
  init.cpp
  kernel/chain.cpp
  kernel/checks.cpp
  kernel/coinstats.cpp
  kernel/context.cpp
  kernel/cs_main.cpp
  kernel/disconnected_transactions.cpp
  kernel/mempool_removal_reason.cpp
  mapport.cpp
  net.cpp
  net_processing.cpp
  netgroup.cpp
  node/abort.cpp
  node/blockmanager_args.cpp
  node/blockstorage.cpp
  node/caches.cpp
  node/chainstate.cpp
  node/chainstatemanager_args.cpp
  node/coin.cpp
  node/coins_view_args.cpp
  node/connection_types.cpp
  node/context.cpp
  node/database_args.cpp
  node/eviction.cpp
  node/interface_ui.cpp
  node/interfaces.cpp
  node/kernel_notifications.cpp
  node/mempool_args.cpp
  node/mempool_persist.cpp
  node/mempool_persist_args.cpp
  node/miner.cpp
  node/randomx_miner.cpp
  node/x25x_miner.cpp
  node/privacy_provider.cpp
  opencl/opencl_runtime.cpp
  opencl/gpu_sieve.cpp
  node/mini_miner.cpp
  node/minisketchwrapper.cpp
  node/peerman_args.cpp
  node/psbt.cpp
  node/timeoffsets.cpp
  node/transaction.cpp
  node/txdownloadman_impl.cpp
  node/txreconciliation.cpp
  node/utxo_snapshot.cpp
  node/warnings.cpp
  noui.cpp
  policy/ephemeral_policy.cpp
  policy/fees.cpp
  policy/fees_args.cpp
  policy/packages.cpp
  policy/rbf.cpp
  policy/settings.cpp
  policy/truc_policy.cpp
  rest.cpp
  rpc/blockchain.cpp
  rpc/external_signer.cpp
  rpc/fees.cpp
  rpc/mempool.cpp
  rpc/mining.cpp
  rpc/randomx_mining.cpp
  rpc/net.cpp
  rpc/node.cpp
  rpc/output_script.cpp
  rpc/rawtransaction.cpp
  rpc/server.cpp
  rpc/server_util.cpp
  rpc/signmessage.cpp
  rpc/txoutproof.cpp
  rpc/validators.cpp
  rpc/eth_rpc.cpp
  rpc/stratum_rpc.cpp
  stratum/stratum_server.cpp
  stratum/merged_stratum.cpp
  stratum/mining_rewards.cpp
  stratum/parent_chain.cpp
  stratum/multi_merged_stratum.cpp
  stratum/genesis_aux.cpp
  bridge/bridge_node.cpp
  anchor/evm_anchor.cpp
  anchor/private_swap.cpp
  rpc/anchor.cpp
  script/sigcache.cpp
  signet.cpp
  torcontrol.cpp
  txdb.cpp
  txmempool.cpp
  txorphanage.cpp
  txrequest.cpp
  validation.cpp
  validationinterface.cpp
  versionbits.cpp
  qtum/qtumstate.cpp
  qtum/storageresults.cpp
  qtum/qtumledger.cpp
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/init.cpp>
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/stake.cpp>
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/rpc/contract.cpp>
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/rpc/mining.cpp>
  $<$<NOT:$<TARGET_EXISTS:bitcoin_wallet>>:dummywallet.cpp>
)
target_link_libraries(bitcoin_node
  PRIVATE
    core_interface
    bitcoin_common
    bitcoin_util
    wattx_trust
    wattx_validators
    wattx_privacy
    wattx_messaging
    $<TARGET_NAME_IF_EXISTS:bitcoin_zmq>
    leveldb
    minisketch
    univalue
    Boost::headers
    $<TARGET_NAME_IF_EXISTS:libevent::core>
    $<TARGET_NAME_IF_EXISTS:libevent::extra>
    $<TARGET_NAME_IF_EXISTS:libevent::pthreads>
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    randomx
)


# Bitcoin Core bitcoind.
if(BUILD_DAEMON)
  add_executable(wattxd
    bitcoind.cpp
    init/bitcoind.cpp
  )
  add_windows_resources(wattxd bitcoind-res.rc)
  target_link_libraries(wattxd
    core_interface
    bitcoin_node
    $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
    Boost::headers
  )
  install_binary_component(wattxd HAS_MANPAGE)
endif()
if(WITH_MULTIPROCESS AND BUILD_DAEMON)
  add_executable(wattx-node
    bitcoind.cpp
    init/bitcoin-node.cpp
  )
  target_link_libraries(wattx-node
    core_interface
    bitcoin_node
    bitcoin_ipc
    $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
    Boost::headers
  )
  install_binary_component(wattx-node)
endif()

if(WITH_MULTIPROCESS AND BUILD_TESTS)
    # bitcoin_ipc_test library target is defined here in src/CMakeLists.txt
    # instead of src/test/CMakeLists.txt so capnp files in src/test/ are able to
    # reference capnp files in src/ipc/capnp/ by relative path. The Cap'n Proto
    # compiler only allows importing by relative path when the importing and
    # imported files are underneath the same compilation source prefix, so the
    # source prefix must be src/, not src/test/
    add_library(bitcoin_ipc_test STATIC EXCLUDE_FROM_ALL
      test/ipc_test.cpp
    )
    target_capnp_sources(bitcoin_ipc_test ${PROJECT_SOURCE_DIR}
      test/ipc_test.capnp
    )
    add_dependencies(bitcoin_ipc_test bitcoin_ipc_headers)
endif()


add_library(bitcoin_cli STATIC EXCLUDE_FROM_ALL
  compat/stdin.cpp
  rpc/client.cpp
)
target_link_libraries(bitcoin_cli
  PUBLIC
    core_interface
    univalue
)


# Bitcoin Core RPC client
if(BUILD_CLI)
  add_executable(wattx-cli bitcoin-cli.cpp)
  add_windows_resources(wattx-cli bitcoin-cli-res.rc)
  target_link_libraries(wattx-cli
    core_interface
    bitcoin_cli
    bitcoin_common
    bitcoin_util
    libevent::core
    libevent::extra
  )
  install_binary_component(wattx-cli HAS_MANPAGE)
endif()


if(BUILD_TX)
  add_executable(wattx-tx bitcoin-tx.cpp)
  add_windows_resources(wattx-tx bitcoin-tx-res.rc)
  target_link_libraries(wattx-tx
    core_interface
    bitcoin_common
    bitcoin_util
    univalue
    Boost::headers
  )
  install_binary_component(wattx-tx HAS_MANPAGE)
endif()


if(BUILD_UTIL)
  add_executable(wattx-util bitcoin-util.cpp)
  add_windows_resources(wattx-util bitcoin-util-res.rc)
  target_link_libraries(wattx-util
    core_interface
    bitcoin_common
    bitcoin_util
    Boost::headers
  )
  install_binary_component(wattx-util HAS_MANPAGE)
endif()


if(BUILD_GUI)
  add_subdirectory(qt)
endif()


if(BUILD_KERNEL_LIB)
  add_subdirectory(kernel)
endif()

if(BUILD_UTIL_CHAINSTATE)
  add_executable(wattx-chainstate
    bitcoin-chainstate.cpp
  )
  # TODO: The `SKIP_BUILD_RPATH` property setting can be deleted
  #       in the future after reordering Guix script commands to
  #       perform binary checks after the installation step.
  # Relevant discussions:
  # - https://github.com/hebasto/bitcoin/pull/236#issuecomment-2183120953
  # - https://github.com/bitcoin/bitcoin/pull/30312#issuecomment-2191235833
  set_target_properties(wattx-chainstate PROPERTIES
    SKIP_BUILD_RPATH OFF
  )
  target_link_libraries(wattx-chainstate
    PRIVATE
      core_interface
      bitcoinkernel
  )
endif()


add_subdirectory(test/util)
if(BUILD_BENCH)
  add_subdirectory(bench)
endif()

if(BUILD_TESTS)
  add_subdirectory(test)
endif()

if(BUILD_FUZZ_BINARY)
  add_subdirectory(test/fuzz)
endif()
