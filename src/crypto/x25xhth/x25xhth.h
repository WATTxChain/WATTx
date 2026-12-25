// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_X25XHTH_X25XHTH_H
#define BITCOIN_CRYPTO_X25XHTH_X25XHTH_H

#include <cstddef>
#include <cstdint>

/**
 * X25X as HelpTheHomeless (HTH) hashes its 80-byte headers, for its merged-mining
 * proofs. Not to be confused with namespace x25x, WATTx's own multi-algorithm
 * framework. Output is in HTH's internal byte order (compared little-endian).
 */
void HthX25XHash(const uint8_t* data, size_t len, uint8_t out[32]);

#endif // BITCOIN_CRYPTO_X25XHTH_X25XHTH_H
