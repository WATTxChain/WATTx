// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_PARENT_CHAIN_GOOSE_H
#define WATTX_STRATUM_PARENT_CHAIN_GOOSE_H

#include <arith_uint256.h>
#include <auxpow/auxpow.h>
#include <crypto/common.h>
#include <stratum/parent_chain_base.h>
#include <util/strencodings.h>

#include <algorithm>

namespace merged_stratum {

/**
 * GooseCoin (RandomX, 194-byte header) parent chain.
 *
 * The WATTx commitment is the header's 32-byte `miner` field. The block's split
 * section names the miners' own GooseCoin addresses (the pool's while there are no
 * shares), and GooseCoin pays the split, so the block is an ordinary valid GooseCoin
 * block (GooseCoin spec 02: "No rule requires the header's miner to be in the split").
 *
 * Talks to a goosenode built with contrib/goosecoin/goosenode-local-template.patch:
 *   POST /local/template {"miner","pay","split"}  -> net_id, 186-byte header, body, paid
 *   POST /local/submit   {"block"}        -> status
 * goosenode serves /local/ to its own machine only, authorised by the token in its
 * data folder; that token goes in this chain's `password`.
 */
class GooseChainHandler : public ParentChainHandlerBase {
public:
    explicit GooseChainHandler(const ParentChainConfig& config)
        : ParentChainHandlerBase(config) {}

    bool GetBlockTemplate(
        std::string& hashing_blob,
        std::string& full_template,
        std::string& seed_hash,
        uint64_t& height,
        uint64_t& difficulty,
        ParentCoinbaseData& coinbase_data
    ) override {
        // Only the height matters here (the poller watches it); the job's real
        // template is fetched by PrepareTaggedTemplate once the commitment is known.
        if (!FetchTemplate(m_config.wallet_address, "", coinbase_data)) return false;
        hashing_blob.clear();
        full_template.clear();
        height = coinbase_data.parent_height;
        // Expected hashes per block; reward scoring compares miners' shares with it.
        const arith_uint256 target = UintToArith256(coinbase_data.parent_target);
        difficulty = std::max<uint64_t>(1, (~arith_uint256() / (target == 0 ? arith_uint256(1) : target)).GetLow64());
        seed_hash = HexStr(auxpow::GooseEpochKey(auxpow::GetGooseNetId(), height));
        return true;
    }

    bool PrepareTaggedTemplate(
        ParentCoinbaseData& coinbase_data,
        const std::vector<uint8_t>& merge_mining_tag
    ) override {
        const uint64_t height = coinbase_data.parent_height;
        ParentCoinbaseData tagged;
        if (merge_mining_tag.size() != 34 ||
            !FetchTemplate(HexStr(Span{merge_mining_tag}.subspan(2)), coinbase_data.goose_split, tagged)) return false;
        // The job's RandomX key and height came from the first call.
        if (tagged.parent_height != height) return false;
        coinbase_data = std::move(tagged);
        return true;
    }

    bool ParseBlockTemplate(const std::string&, ParentCoinbaseData&) override { return true; }

    std::string BuildHashingBlob(
        const ParentCoinbaseData& coinbase_data,
        const std::vector<uint8_t>& merge_mining_tag
    ) override {
        const auto& h = coinbase_data.goose_header;
        if (h.size() != auxpow::GOOSE_NONCE_OFFSET || merge_mining_tag.size() != 34 ||
            !std::equal(merge_mining_tag.begin() + 2, merge_mining_tag.end(),
                        h.begin() + auxpow::GOOSE_MINER_OFFSET)) return "";
        std::vector<uint8_t> blob = h;
        blob.resize(auxpow::GOOSE_HEADER_SIZE, 0);
        return HexStr(blob);
    }

    uint256 CalculatePoWHash(const std::vector<uint8_t>& hashing_blob, const std::string&) override {
        return auxpow::GoosePoWHash(hashing_blob);  // the function consensus uses
    }

    std::unique_ptr<IParentBlockHeader> BuildBlockHeader(const ParentCoinbaseData&, uint32_t) override {
        return nullptr;  // blocks are assembled from the job's own header and body
    }

    bool SubmitBlock(const std::string& block_hex) override {
        const std::string response = HttpPost("/local/submit", "{\"block\":\"" + block_hex + "\"}");
        const std::string status = ParseJsonString(response, "status");
        if (status == "accepted") return true;
        LogPrintf("GooseChain: block not accepted: %s\n", response.substr(0, 200));
        return false;
    }

    // extra_data: the 8 nonce bytes as hex, as they stand in the header.
    CAuxPow CreateAuxPow(
        const CBlockHeader&,
        const ParentCoinbaseData& coinbase_data,
        uint32_t,
        const std::vector<uint8_t>&,
        const std::string& extra_data = ""
    ) override {
        CAuxPow proof;
        proof.parentAlgoId = static_cast<uint8_t>(AuxPowAlgo::GOOSERX);
        proof.nChainId = m_config.chain_id;
        proof.parentHeaderRaw = coinbase_data.goose_header;
        const std::vector<uint8_t> nonce = ParseHex(extra_data);
        proof.parentHeaderRaw.insert(proof.parentHeaderRaw.end(), nonce.begin(), nonce.end());
        if (proof.parentHeaderRaw.size() == auxpow::GOOSE_HEADER_SIZE) {
            proof.parentBlock.timestamp = ReadLE64(proof.parentHeaderRaw.data() + auxpow::GOOSE_TIME_OFFSET);
        }
        return proof;
    }

    uint256 DifficultyToTarget(uint64_t difficulty) override {
        return ArithToUint256(~arith_uint256() / (difficulty ? difficulty : 1));
    }

protected:
    std::string ExtraHeaders() const override {
        return "X-Goose-Token: " + m_config.daemon_password + "\r\n";
    }

private:
    bool FetchTemplate(const std::string& miner_hex, const std::string& split_hex, ParentCoinbaseData& out) {
        const std::string response = HttpPost("/local/template",
            "{\"miner\":\"" + miner_hex + "\",\"pay\":\"" + m_config.wallet_address +
            "\",\"split\":\"" + split_hex + "\"}");
        const std::vector<uint8_t> header = ParseHex(ParseJsonString(response, "header"));
        std::vector<uint8_t> body = ParseHex(ParseJsonString(response, "body"));
        if (header.size() != auxpow::GOOSE_NONCE_OFFSET || body.empty()) {
            LogPrintf("GooseChain: no template: %s\n",
                      response.empty() ? "no answer from goosenode" : response.substr(0, 200));
            return false;
        }
        // Another network means another RandomX key: every share would be refused.
        const std::string net_id = ParseJsonString(response, "net_id");
        if (net_id != auxpow::GetGooseNetId()) {
            LogPrintf("GooseChain: goosenode is on %s, this WATTx network accepts %s\n",
                      net_id, auxpow::GetGooseNetId());
            return false;
        }
        const std::string refused = ParseJsonString(response, "split_refused");
        if (!refused.empty()) {
            LogPrintf("GooseChain: goosenode refused the miners' split (%s), this block pays the pool\n", refused);
        }
        out.goose_header = header;
        out.goose_body = std::move(body);
        out.parent_height = ReadLE64(header.data() + auxpow::GOOSE_HEIGHT_OFFSET);
        std::reverse_copy(header.begin() + auxpow::GOOSE_TARGET_OFFSET,
                          header.begin() + auxpow::GOOSE_TARGET_OFFSET + 32,
                          out.parent_target.begin());
        return true;
    }
};

}  // namespace merged_stratum

#endif  // WATTX_STRATUM_PARENT_CHAIN_GOOSE_H
