// Copyright (c) 2026 The WATTx developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WATTX_STRATUM_GENESIS_AUX_H
#define WATTX_STRATUM_GENESIS_AUX_H

/**
 * Merged mining of the 7 WATTx-LLM genesis chains WITH WATTx as the parent.
 *
 * The genesis chains (CPU, GPU, MEMORY, STORAGE, NETWORK, INPUT, OUTPUT) each accept
 * work from one WATTx algorithm. This client:
 *   1. polls the local genesis API (GET /auxpow/work) for the current commitment,
 *      b"GNSS" + 32-byte merkle root over the 7 chains' block templates;
 *   2. lets the stratum add that commitment to the WATTx coinbase as a zero-value
 *      OP_RETURN output (no consensus change: OP_RETURN outputs are always valid);
 *   3. for each accepted pool share that meets a genesis chain's target, POSTs a proof
 *      (WATTx aux header, coinbase, coinbase merkle branch, share PoW hash) to
 *      /auxpow/submit with the shared secret, from a background thread.
 *
 * Nothing here can affect WATTx block validity or the stratum's own work: if the
 * genesis API is down or slow, jobs are built without the commitment and shares are
 * simply not forwarded. Enabled with -genesisaux=<host:port> (localhost only).
 */

#include <arith_uint256.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace genesis_aux {

struct ChainWork {
    std::string chain;                    // "cpu", "gpu", ...
    std::string work_hash;                // hex, internal order
    std::vector<std::string> aux_branch;  // hex, internal order
    arith_uint256 target;
};

struct Work {
    std::vector<uint8_t> commitment;               // "GNSS" + root (36 bytes)
    std::map<uint8_t, ChainWork> by_algo;          // x25x algorithm id -> chain
    int64_t fetched_at{0};
};

class Client {
public:
    ~Client();

    /** endpoint = "host:port" of the genesis API; empty disables. */
    void Start(const std::string& endpoint, const std::string& secret);
    void Stop();
    bool Enabled() const { return m_enabled.load(); }

    /** Current work (null when disabled, unreachable or stale). */
    std::shared_ptr<const Work> CurrentWork() const;

    /** Coinbase with an extra OP_RETURN <commitment> output (or `cb` unchanged). */
    static CTransactionRef AddCommitment(const CTransactionRef& cb, const std::vector<uint8_t>& commitment);

    /**
     * Forward an accepted share if it meets the matching chain's target.
     * Never blocks: the proof is queued for the submit thread.
     */
    void MaybeSubmitShare(const std::shared_ptr<const Work>& work, uint8_t algo_id,
                          const std::string& header_hex, const CTransactionRef& coinbase,
                          const std::vector<uint256>& coinbase_branch, const arith_uint256& share_hash);

    struct Stats { uint64_t polls_ok{0}, polls_failed{0}, submitted{0}, accepted{0}, rejected{0}, dropped{0}; };
    Stats GetStats() const;

private:
    void PollThread();
    void SubmitThread();
    bool FetchWork();
    bool HttpRequest(const std::string& method, const std::string& path, const std::string& body,
                     std::string& response_body, int& status) const;

    std::string m_host;
    uint16_t m_port{0};
    std::string m_secret;

    std::atomic<bool> m_enabled{false};
    std::atomic<bool> m_running{false};
    std::thread m_poll_thread;
    std::thread m_submit_thread;

    mutable std::mutex m_work_mutex;
    std::shared_ptr<const Work> m_work;

    std::mutex m_queue_mutex;
    std::condition_variable m_queue_cv;
    std::condition_variable m_poll_cv;
    std::deque<std::string> m_queue;     // JSON bodies
    std::atomic<bool> m_refresh_requested{false};

    mutable std::mutex m_stats_mutex;
    Stats m_stats;
};

} // namespace genesis_aux

#endif // WATTX_STRATUM_GENESIS_AUX_H
