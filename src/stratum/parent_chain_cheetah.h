// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H
#define WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H

#include <stratum/parent_chain_bitcoin.h>
#include <univalue.h>

#include <mutex>

namespace merged_stratum {

/**
 * Cheetahcoin (SHA256d). Blocks and proofs are plain Bitcoin ones, so WATTx consensus
 * already verifies them. What differs is difficulty: the required nBits is a function of
 * the block's own nTime. Seconds after a block it may be a "spike" (difficulty ~20
 * billion); after four minutes it falls to the minimum. nTime and nBits are therefore one
 * pair, and a template fetched later at the same height can be easier or far harder.
 * Every pair seen stays valid until the height is mined, so keep the easiest.
 */
class CheetahChainHandler : public BitcoinChainHandler {
public:
    explicit CheetahChainHandler(const ParentChainConfig& config) : BitcoinChainHandler(config) {}

    //! WATTx allows two hours between the parent's and its own block time; stay well inside.
    static constexpr int64_t MAX_KEEP_SECONDS{3600};

    /** Whether `kept` still beats a newly fetched template for the same block. */
    static bool KeepEarlier(const ParentCoinbaseData& kept, const ParentCoinbaseData& fresh)
    {
        return kept.header_snapshot && fresh.header_snapshot &&
               kept.parent_prevhash == fresh.parent_prevhash &&
               kept.parent_height == fresh.parent_height &&
               int64_t(fresh.parent_time) - int64_t(kept.parent_time) < MAX_KEEP_SECONDS &&
               UintToArith256(kept.parent_target) > UintToArith256(fresh.parent_target);
    }

    bool GetBlockTemplate(std::string& hashing_blob, std::string& full_template, std::string& seed_hash,
                          uint64_t& height, uint64_t& difficulty, ParentCoinbaseData& cd) override
    {
        // Called from the poller, job and hashrate threads.
        std::lock_guard<std::mutex> lock(m_kept_mutex);
        Template t;
        if (!BitcoinChainHandler::GetBlockTemplate(t.blob, t.full, seed_hash, height, t.difficulty, t.cd)) return false;
        if (t.cd.extranonce_offset == 0) {
            LogPrintf("CheetahChain: no coinbase could be built (is the pool address valid?)\n");
            return false;
        }
        if (!KeepEarlier(m_kept.cd, t.cd)) m_kept = std::move(t);
        hashing_blob = m_kept.blob;
        full_template = m_kept.full;
        difficulty = m_kept.difficulty;
        cd = m_kept.cd;
        return true;
    }

    /** The daemon's own estimate. One block's difficulty says nothing here; 0 if unknown. */
    uint64_t NetworkHashrate()
    {
        UniValue v;
        if (!v.read(JsonRpcCall("getnetworkhashps", "[]")) || !v.isObject() || !v["result"].isNum()) return 0;
        const double rate = v["result"].get_real();
        return rate >= 1 && rate < 1e18 ? static_cast<uint64_t>(rate) : 0;
    }

private:
    struct Template {
        std::string blob;
        std::string full;
        uint64_t difficulty{0};
        ParentCoinbaseData cd;
    };
    std::mutex m_kept_mutex;
    Template m_kept;
};

} // namespace merged_stratum

#endif // WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H
