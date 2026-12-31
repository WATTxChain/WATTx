// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H
#define WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H

#include <hash.h>
#include <stratum/parent_chain_bitcoin.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <atomic>
#include <chrono>
#include <mutex>

namespace merged_stratum {

/**
 * Cheetahcoin (SHA256d). Blocks and proofs are plain Bitcoin ones, so WATTx consensus
 * already verifies them. What differs is difficulty: the required nBits is a function of
 * the block's own nTime. Seconds after a block it may be a "spike" (difficulty ~20
 * billion); after four minutes it falls to the minimum. nTime and nBits are therefore one
 * pair, and a template fetched later at the same height can be easier or far harder.
 * Every pair seen stays valid until the height is mined, so keep the easiest.
 *
 * Nodes accept a block dated up to 30 seconds ahead, and miners use all of it: minimum
 * difficulty blocks are found 30 seconds before the daemon would offer one. So build that
 * job here as soon as its time is allowed, and have the daemon check it before use.
 */
class CheetahChainHandler : public BitcoinChainHandler {
public:
    explicit CheetahChainHandler(const ParentChainConfig& config) : BitcoinChainHandler(config) {}

    //! WATTx allows two hours between the parent's and its own block time; stay well inside.
    static constexpr int64_t MAX_KEEP_SECONDS{3600};

    //! A block dated this long after its parent has minimum difficulty (except at a retarget).
    static constexpr int64_t EASY_AFTER_SECONDS{241};
    //! How far ahead of its own clock a Cheetahcoin node lets a block be dated.
    static constexpr int64_t MAX_AHEAD_SECONDS{30};
    //! Mainnet's minimum difficulty: its powLimit * 500.
    static constexpr uint32_t MAINNET_EASY_BITS{0x1e01f3ff};

    /** Seconds until a minimum difficulty block may be mined; zero or less if it may be now. */
    static int64_t SecondsToEasy(int64_t parent_block_time, int64_t node_time)
    {
        return parent_block_time + EASY_AFTER_SECONDS - MAX_AHEAD_SECONDS - node_time;
    }

    /** `cd` dated for minimum difficulty instead of the daemon's own time. */
    static ParentCoinbaseData MakeEasy(ParentCoinbaseData cd, int64_t parent_block_time, uint32_t easy_bits)
    {
        arith_uint256 target;
        target.SetCompact(easy_bits);
        cd.parent_time = static_cast<uint32_t>(parent_block_time + EASY_AFTER_SECONDS);
        cd.parent_bits = easy_bits;
        cd.parent_target = ArithToUint256(target);
        return cd;
    }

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
        TryEasy(t);
        if (!KeepEarlier(m_kept.cd, t.cd)) m_kept = std::move(t);
        hashing_blob = m_kept.blob;
        full_template = m_kept.full;
        difficulty = m_kept.difficulty;
        cd = m_kept.cd;
        return true;
    }

    /** Pause before the next poll. The easy window is won within a second, so meet it closely. */
    std::chrono::milliseconds PollDelay() const
    {
        const int64_t left = m_seconds_to_easy;
        return std::chrono::milliseconds{left > 0 && left <= 2 ? 100 : 1000};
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

    /** Replace `t` by the minimum difficulty job for the same block once that may be mined.
     *  Called with m_kept_mutex held. */
    void TryEasy(Template& t)
    {
        m_seconds_to_easy = 0;
        if (m_prev_hash != t.cd.parent_prevhash) {
            UniValue v;
            if (!v.read(JsonRpcCall("getblockheader", "[\"" + t.cd.parent_prevhash.ToString() + "\"]")) ||
                !v.isObject() || !v["result"].isObject() || !v["result"]["time"].isNum()) return;
            m_prev_time = v["result"]["time"].getInt<int64_t>();
            m_prev_hash = t.cd.parent_prevhash;
            m_easy_refused = false;
        }

        arith_uint256 easy_target;
        easy_target.SetCompact(m_easy_bits);
        if (int64_t(t.cd.parent_time) >= m_prev_time + EASY_AFTER_SECONDS) {
            // The daemon offers it by itself. Test chains have an easier minimum: learn it.
            if (UintToArith256(t.cd.parent_target) > easy_target) m_easy_bits = t.cd.parent_bits;
            return;
        }
        const int64_t left = SecondsToEasy(m_prev_time, t.cd.parent_time);
        m_seconds_to_easy = left;
        if (left > 0 || m_easy_refused) return;
        if (m_kept.cd.header_snapshot && m_kept.cd.parent_prevhash == t.cd.parent_prevhash &&
            UintToArith256(m_kept.cd.parent_target) >= easy_target) return; // have it already

        Template easy = t;
        easy.cd = MakeEasy(t.cd, m_prev_time, m_easy_bits);
        BitcoinBlockHeader header;
        header.nVersion = easy.cd.parent_version;
        header.hashPrevBlock = easy.cd.parent_prevhash;
        header.nTime = easy.cd.parent_time;
        header.nBits = easy.cd.parent_bits;
        header.nNonce = 0;
        easy.blob = HexStr(header.Serialize());
        arith_uint256 max_target;
        max_target.SetCompact(0x1d00ffff);
        easy.difficulty = (max_target / easy_target).GetLow64();

        // A proposal is checked like a real block, bar its proof of work, and not relayed.
        header.hashMerkleRoot = Hash(easy.cd.coinbase_tx);
        UniValue v;
        if (!v.read(JsonRpcCall("getblocktemplate", "[{\"mode\":\"proposal\",\"data\":\"" +
                                HexStr(header.Serialize()) + "01" + HexStr(easy.cd.coinbase_tx) + "\"}]")) ||
            !v.isObject() || !v["error"].isNull() || !v.exists("result")) return;
        if (!v["result"].isNull()) {
            // "time-too-new" passes with time. Anything else, as at a retarget, does not.
            const std::string why = v["result"].isStr() ? v["result"].get_str() : v["result"].write();
            if (why == "time-too-new") return;
            LogPrintf("CheetahChain: no early minimum difficulty job at height %lu: %s\n", t.cd.parent_height, why);
            m_easy_refused = true;
            return;
        }
        LogPrintf("CheetahChain: minimum difficulty job at height %lu, dated %d s ahead\n",
                  t.cd.parent_height, int64_t(easy.cd.parent_time) - int64_t(t.cd.parent_time));
        t = std::move(easy);
    }

    std::mutex m_kept_mutex;
    Template m_kept;
    uint256 m_prev_hash;              //!< block being built on, and its time
    int64_t m_prev_time{0};
    bool m_easy_refused{false};       //!< the daemon refused an early job on m_prev_hash
    uint32_t m_easy_bits{MAINNET_EASY_BITS};
    std::atomic<int64_t> m_seconds_to_easy{0};
};

} // namespace merged_stratum

#endif // WATTX_STRATUM_PARENT_CHAIN_CHEETAH_H
