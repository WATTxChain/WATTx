// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_PARENT_CHAIN_X25X_H
#define WATTX_STRATUM_PARENT_CHAIN_X25X_H

#include <crypto/x25xhth/x25xhth.h>
#include <stratum/parent_chain_bitcoin.h>
#include <univalue.h>

namespace merged_stratum {

/**
 * HelpTheHomeless (X25X). A Dash-family chain: Bitcoin's 80-byte header, but the
 * coinbase must also pay the masternodes (and any superblock) and carries an extra
 * payload that commits to the masternode list. That commitment covers the template's
 * special transactions, so the block takes the whole template rather than only the
 * coinbase, and the proof carries the coinbase as raw bytes: WATTx's transaction
 * format has no room for the payload.
 */
class X25XChainHandler : public BitcoinChainHandler {
public:
    explicit X25XChainHandler(const ParentChainConfig& config) : BitcoinChainHandler(config) {}

    bool GetBlockTemplate(std::string& hashing_blob, std::string& full_template, std::string& seed_hash,
                          uint64_t& height, uint64_t& difficulty, ParentCoinbaseData& cd) override
    {
        if (!BitcoinChainHandler::GetBlockTemplate(hashing_blob, full_template, seed_hash, height, difficulty, cd)) return false;
        if (cd.extranonce_offset == 0) {
            LogPrintf("X25XChain: no coinbase could be built (is the pool address valid?)\n");
            return false;
        }
        try {
            return CompleteCoinbase(full_template, cd);
        } catch (const std::exception& e) {
            LogPrintf("X25XChain: unusable block template: %s\n", e.what());
            return false;
        }
    }

    uint256 CalculatePoWHash(const std::vector<uint8_t>& hashing_blob, const std::string& /*seed_hash*/) override
    {
        uint256 hash;
        HthX25XHash(hashing_blob.data(), hashing_blob.size(), hash.begin());
        return hash;
    }

    std::string BuildHashingBlob(const ParentCoinbaseData& cd, const std::vector<uint8_t>& tag) override
    {
        return HexStr(BuildBitcoinHeader(static_cast<uint32_t>(cd.parent_version), cd.parent_prevhash,
                                         FoldBranch(Hash(TaggedCoinbase(cd, tag, {})), cd.txid_branch),
                                         cd.parent_time, cd.parent_bits, /*nonce=*/0));
    }

    CAuxPow CreateAuxPow(const CBlockHeader& /*wattx_header*/, const ParentCoinbaseData& cd, uint32_t nonce,
                         const std::vector<uint8_t>& tag, const std::string& extra_data = "") override
    {
        // Bitcoin-stratum submits: "extranonce8_hex:ntime8_hex". Others leave it empty.
        std::vector<uint8_t> extranonce;
        uint32_t ntime = cd.parent_time;
        if (size_t colon = extra_data.find(':'); colon != std::string::npos) {
            extranonce = ParseHex(extra_data.substr(0, colon));
            ntime = static_cast<uint32_t>(strtoul(extra_data.substr(colon + 1).c_str(), nullptr, 16));
        }
        const std::vector<uint8_t> coinbase = TaggedCoinbase(cd, tag, extranonce);

        CAuxPow proof;
        proof.nChainId = m_config.chain_id;
        proof.parentAlgoId = static_cast<uint8_t>(AuxPowAlgo::X25X);
        proof.parentBlock.timestamp = ntime;
        proof.parentBlock.merkle_root = FoldBranch(Hash(coinbase), cd.txid_branch);
        proof.parentHeaderRaw = BuildBitcoinHeader(static_cast<uint32_t>(cd.parent_version), cd.parent_prevhash,
                                                   proof.parentBlock.merkle_root, ntime, cd.parent_bits, nonce);
        proof.parentHeaderRaw.insert(proof.parentHeaderRaw.end(), coinbase.begin(), coinbase.end());
        proof.coinbaseBranch.vHash = cd.txid_branch;
        proof.coinbaseBranch.nIndex = 0;
        return proof;
    }

protected:
    std::string GetGbtRules() const override { return "[]"; }

private:
    static std::vector<uint8_t> TaggedCoinbase(const ParentCoinbaseData& cd, const std::vector<uint8_t>& tag,
                                               const std::vector<uint8_t>& extranonce)
    {
        std::vector<uint8_t> cb = cd.coinbase_tx;
        if (cd.reserve_offset + tag.size() <= cb.size()) std::copy(tag.begin(), tag.end(), cb.begin() + cd.reserve_offset);
        const size_t n = std::min<size_t>(extranonce.size(), 8);
        if (cd.extranonce_offset + n <= cb.size()) std::copy_n(extranonce.begin(), n, cb.begin() + cd.extranonce_offset);
        return cb;
    }

    static void PutCompactSize(std::vector<uint8_t>& v, size_t n)
    {
        if (n < 0xfd) {
            v.push_back(static_cast<uint8_t>(n));
        } else {
            if (n > 0xffff) throw std::runtime_error("oversized field");
            v.insert(v.end(), {0xfd, static_cast<uint8_t>(n), static_cast<uint8_t>(n >> 8)});
        }
    }

    // The base class built version | input | one output with everything | locktime.
    // Keep the input, pay out what the template demands, and add the payload.
    static bool CompleteCoinbase(const std::string& response, ParentCoinbaseData& cd)
    {
        UniValue reply;
        if (!reply.read(response)) return false;
        const UniValue& t = reply["result"];

        struct Out { int64_t amount; std::vector<uint8_t> script; };
        std::vector<Out> outs;
        int64_t pool = t["coinbasevalue"].getInt<int64_t>();
        for (const char* key : {"masternode", "superblock"}) {
            if (!t[key].isArray()) continue;
            for (const UniValue& o : t[key].getValues()) {
                Out out{o["amount"].getInt<int64_t>(), ParseHex(o["script"].get_str())};
                if (out.amount < 0 || out.script.empty()) return false;
                pool -= out.amount;
                outs.push_back(std::move(out));
            }
        }
        if (pool < 0) return false;

        const std::vector<uint8_t>& base = cd.coinbase_tx;
        const size_t outputs_at = cd.extranonce_offset + 8 + 4; // extranonce ends the script, then the sequence
        const size_t spk_at = outputs_at + 1 + 8;
        if (base.size() < spk_at + 1 + 4 || base[outputs_at] != 1) return false;
        outs.insert(outs.begin(), Out{pool, {base.begin() + spk_at + 1, base.end() - 4}});

        const std::vector<uint8_t> payload = ParseHex(t["coinbase_payload"].isStr() ? t["coinbase_payload"].get_str() : "");
        std::vector<uint8_t> cb(base.begin(), base.begin() + outputs_at);
        if (!payload.empty()) { // version 3, type 5: a coinbase with a payload
            const uint8_t head[4] = {3, 0, 5, 0};
            std::copy(head, head + 4, cb.begin());
        }
        PutCompactSize(cb, outs.size());
        for (const Out& o : outs) {
            for (int i = 0; i < 8; i++) cb.push_back(static_cast<uint8_t>(static_cast<uint64_t>(o.amount) >> (8 * i)));
            PutCompactSize(cb, o.script.size());
            cb.insert(cb.end(), o.script.begin(), o.script.end());
        }
        cb.insert(cb.end(), 4, 0); // locktime
        if (!payload.empty()) {
            PutCompactSize(cb, payload.size());
            cb.insert(cb.end(), payload.begin(), payload.end());
        }
        cd.coinbase_tx = std::move(cb);

        cd.raw_transactions.clear();
        std::vector<uint256> txids{uint256{}}; // the coinbase's own id does not enter its branch
        for (const UniValue& tx : t["transactions"].getValues()) {
            cd.raw_transactions.push_back(ParseHex(tx["data"].get_str()));
            txids.push_back(Hash(cd.raw_transactions.back()));
        }
        cd.txid_branch = BuildMerkleBranch(txids, 0);
        return true;
    }
};

} // namespace merged_stratum

#endif // WATTX_STRATUM_PARENT_CHAIN_X25X_H
