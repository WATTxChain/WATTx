// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_GOOSE_PAYOUTS_H
#define WATTX_STRATUM_GOOSE_PAYOUTS_H

#include <bech32.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace merged_stratum {

/**
 * A GooseCoin address as 64 lowercase hex digits, from "goose1..." (bech32m) or hex.
 * Nothing for anything else, and for the reserved addresses (first 31 bytes zero):
 * GooseCoin refuses a block that pays one.
 */
inline std::optional<std::string> ParseGooseAddress(const std::string& text)
{
    std::vector<uint8_t> addr;
    if (text.size() == 64 && IsHex(text)) {
        addr = ParseHex(text);
    } else {
        const auto dec = bech32::Decode(text);
        if (dec.encoding != bech32::Encoding::BECH32M || dec.hrp != "goose") return std::nullopt;
        if (!ConvertBits<5, 8, false>([&](unsigned char c) { addr.push_back(c); }, dec.data.begin(), dec.data.end())) {
            return std::nullopt;
        }
    }
    if (addr.size() != 32) return std::nullopt;
    if (std::all_of(addr.begin(), addr.begin() + 31, [](uint8_t b) { return b == 0; })) return std::nullopt;
    return HexStr(addr);
}

/**
 * The last shares of the pool, by GooseCoin address: who the next GooseCoin block pays.
 * All shares have one difficulty, so a share counts 1. Not thread-safe.
 */
class GooseShareWindow
{
public:
    static constexpr size_t MIN_SHARES = 512;     // GooseCoin's own pool
    static constexpr size_t MAX_SHARES = 100'000;
    static constexpr size_t MAX_MEMBERS = 4096;   // goosenode picks at most 1,024 of these

    /** Eight blocks' worth of work, as in GooseCoin's own pool (512 shares, 64 per block). */
    void Resize(uint64_t parent_difficulty, uint64_t share_difficulty)
    {
        const uint64_t per_block = parent_difficulty / std::max<uint64_t>(1, share_difficulty);
        m_size = std::clamp<uint64_t>(std::min<uint64_t>(per_block, MAX_SHARES) * 8, MIN_SHARES, MAX_SHARES);
        Trim();
    }

    void Add(const std::string& address_hex)
    {
        m_shares.push_back(address_hex);
        Trim();
    }

    /**
     * For goosenode's /local/template: 32 address bytes and a 4-byte big-endian share count
     * for each member, as hex, the member with the oldest share first.
     */
    std::string SplitHex() const
    {
        struct Member { uint32_t count{0}; size_t first{0}; };
        std::map<std::string, Member> members;
        for (size_t i = 0; i < m_shares.size(); ++i) {
            auto [it, added] = members.try_emplace(m_shares[i]);
            if (added) it->second.first = i;
            ++it->second.count;
        }
        std::vector<std::pair<std::string, Member>> list(members.begin(), members.end());
        const auto older = [](const auto& a, const auto& b) { return a.second.first < b.second.first; };
        std::sort(list.begin(), list.end(), older);
        if (list.size() > MAX_MEMBERS) {
            std::stable_sort(list.begin(), list.end(),
                             [](const auto& a, const auto& b) { return a.second.count > b.second.count; });
            list.resize(MAX_MEMBERS);
            std::sort(list.begin(), list.end(), older);
        }
        std::string out;
        out.reserve(list.size() * 72);
        for (const auto& [address, m] : list) {
            const uint8_t be[4] = {uint8_t(m.count >> 24), uint8_t(m.count >> 16), uint8_t(m.count >> 8), uint8_t(m.count)};
            out += address + HexStr(be);
        }
        return out;
    }

private:
    void Trim()
    {
        while (m_shares.size() > m_size) m_shares.pop_front();
    }

    std::deque<std::string> m_shares;
    size_t m_size{MIN_SHARES};
};

} // namespace merged_stratum

#endif // WATTX_STRATUM_GOOSE_PAYOUTS_H
