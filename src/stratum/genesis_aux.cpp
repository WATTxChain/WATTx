// Copyright (c) 2026 The WATTx developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <stratum/genesis_aux.h>

#include <core_io.h>
#include <logging.h>
#include <script/script.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace genesis_aux {

#ifdef WIN32
static void CloseFd(int fd) { closesocket(fd); }
#else
static void CloseFd(int fd) { close(fd); }
#endif

static constexpr int POLL_SECONDS = 10;
static constexpr int64_t WORK_MAX_AGE_SECONDS = 60;   // older work is not committed to
static constexpr size_t MAX_QUEUE = 256;
static constexpr int HTTP_TIMEOUT_SECONDS = 5;
static constexpr size_t MAX_RESPONSE_BYTES = 1 << 20;
static const uint8_t MAGIC[4] = {'G', 'N', 'S', 'S'};

Client::~Client() { Stop(); }

void Client::Start(const std::string& endpoint, const std::string& secret)
{
    if (endpoint.empty() || m_running.load()) return;
    auto colon = endpoint.rfind(':');
    if (colon == std::string::npos) {
        LogPrintf("GenesisAux: -genesisaux must be host:port (got \"%s\"); disabled\n", endpoint);
        return;
    }
    m_host = endpoint.substr(0, colon);
    uint16_t port{0};
    if (!ParseUInt16(endpoint.substr(colon + 1), &port) || port == 0) {
        LogPrintf("GenesisAux: bad port in -genesisaux=%s; disabled\n", endpoint);
        return;
    }
    // The genesis API exposes write endpoints and the secret travels in clear HTTP:
    // refuse anything that is not loopback.
    if (m_host != "127.0.0.1" && m_host != "localhost" && m_host != "::1") {
        LogPrintf("GenesisAux: -genesisaux must point at localhost (got %s); disabled\n", m_host);
        return;
    }
    if (m_host == "localhost") m_host = "127.0.0.1";
    m_port = port;
    m_secret = secret;
    m_running = true;
    m_enabled = true;
    m_poll_thread = std::thread(&Client::PollThread, this);
    m_submit_thread = std::thread(&Client::SubmitThread, this);
    LogPrintf("GenesisAux: merged mining genesis chains via %s:%u%s\n", m_host, m_port,
              m_secret.empty() ? " (no secret: only natively verifiable shares will be accepted)" : "");
}

void Client::Stop()
{
    if (!m_running.exchange(false)) return;
    m_enabled = false;
    m_queue_cv.notify_all();
    m_poll_cv.notify_all();
    if (m_poll_thread.joinable()) m_poll_thread.join();
    if (m_submit_thread.joinable()) m_submit_thread.join();
}

std::shared_ptr<const Work> Client::CurrentWork() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    if (!m_work || GetTime() - m_work->fetched_at > WORK_MAX_AGE_SECONDS) return nullptr;
    return m_work;
}

Client::Stats Client::GetStats() const
{
    std::lock_guard<std::mutex> lock(m_stats_mutex);
    return m_stats;
}

CTransactionRef Client::AddCommitment(const CTransactionRef& cb, const std::vector<uint8_t>& commitment)
{
    if (!cb || commitment.size() != 36 || std::memcmp(commitment.data(), MAGIC, 4) != 0) return cb;
    CMutableTransaction m(*cb);
    m.vout.emplace_back(0, CScript() << OP_RETURN << commitment);
    return MakeTransactionRef(std::move(m));
}

void Client::MaybeSubmitShare(const std::shared_ptr<const Work>& work, uint8_t algo_id,
                              const std::string& header_hex, const CTransactionRef& coinbase,
                              const std::vector<uint256>& coinbase_branch, const arith_uint256& share_hash)
{
    if (!m_enabled.load() || !work || !coinbase || header_hex.empty()) return;
    auto it = work->by_algo.find(algo_id);
    if (it == work->by_algo.end()) return;
    const ChainWork& cw = it->second;
    if (share_hash > cw.target) return;

    UniValue proof(UniValue::VOBJ);
    proof.pushKV("chain", cw.chain);
    proof.pushKV("work_hash", cw.work_hash);
    UniValue aux(UniValue::VARR);
    for (const auto& h : cw.aux_branch) aux.push_back(h);
    proof.pushKV("aux_branch", aux);
    proof.pushKV("header", header_hex);
    proof.pushKV("coinbase", EncodeHexTx(*coinbase));
    UniValue branch(UniValue::VARR);
    for (const auto& h : coinbase_branch) branch.push_back(HexStr(h));   // internal byte order
    proof.pushKV("coinbase_branch", branch);
    proof.pushKV("coinbase_index", 0);
    proof.pushKV("pow_hash", HexStr(ArithToUint256(share_hash)));       // internal byte order

    {
        std::lock_guard<std::mutex> lock(m_queue_mutex);
        if (m_queue.size() >= MAX_QUEUE) {
            std::lock_guard<std::mutex> s(m_stats_mutex);
            m_stats.dropped++;
            return;
        }
        m_queue.push_back(proof.write());
    }
    m_queue_cv.notify_one();
}

void Client::PollThread()
{
    while (m_running.load()) {
        bool ok = FetchWork();
        {
            std::lock_guard<std::mutex> s(m_stats_mutex);
            (ok ? m_stats.polls_ok : m_stats.polls_failed)++;
        }
        std::unique_lock<std::mutex> lock(m_queue_mutex);
        m_poll_cv.wait_for(lock, std::chrono::seconds(POLL_SECONDS),
                           [this] { return !m_running.load() || m_refresh_requested.load(); });
        m_refresh_requested = false;
    }
}

void Client::SubmitThread()
{
    while (m_running.load()) {
        std::string body;
        {
            std::unique_lock<std::mutex> lock(m_queue_mutex);
            m_queue_cv.wait(lock, [this] { return !m_running.load() || !m_queue.empty(); });
            if (!m_running.load()) return;
            body = std::move(m_queue.front());
            m_queue.pop_front();
        }
        std::string resp;
        int status = 0;
        bool ok = HttpRequest("POST", "/auxpow/submit", body, resp, status);
        bool accepted = false;
        if (ok && status == 200) {
            UniValue v;
            if (v.read(resp) && v.isObject() && v["results"].isArray() && !v["results"].empty()) {
                const UniValue& r = v["results"][0];
                accepted = r["accepted"].isBool() && r["accepted"].get_bool();
                if (accepted) {
                    LogPrintf("GenesisAux: share mined %s block #%d (%s)\n",
                              r["chain"].getValStr(), r["index"].isNum() ? r["index"].getInt<int>() : -1,
                              r["mode"].getValStr());
                } else {
                    LogDebug(BCLog::RPC, "GenesisAux: share rejected by %s chain: %s\n",
                             r["chain"].getValStr(), r["reason"].getValStr());
                }
            }
        }
        {
            std::lock_guard<std::mutex> s(m_stats_mutex);
            m_stats.submitted++;
            (accepted ? m_stats.accepted : m_stats.rejected)++;
        }
        // A genesis block was found: that chain's templates changed, fetch new work now.
        if (accepted) {
            m_refresh_requested = true;
            m_poll_cv.notify_all();
        }
    }
}

bool Client::FetchWork()
{
    std::string resp;
    int status = 0;
    if (!HttpRequest("GET", "/auxpow/work", "", resp, status) || status != 200) return false;

    UniValue v;
    if (!v.read(resp) || !v.isObject()) return false;
    const std::string commitment_hex = v["commitment"].getValStr();
    auto commitment = ParseHex(commitment_hex);
    if (commitment.size() != 36 || std::memcmp(commitment.data(), MAGIC, 4) != 0) return false;

    auto work = std::make_shared<Work>();
    work->commitment = std::move(commitment);
    work->fetched_at = GetTime();
    const UniValue& chains = v["chains"];
    if (!chains.isObject()) return false;
    for (const std::string& name : chains.getKeys()) {
        const UniValue& c = chains[name];
        if (!c.isObject() || !c["algo_id"].isNum()) continue;
        ChainWork cw;
        cw.chain = name;
        cw.work_hash = c["work_hash"].getValStr();
        for (size_t i = 0; i < c["aux_branch"].size(); ++i) cw.aux_branch.push_back(c["aux_branch"][i].getValStr());
        uint256 t;
        auto tb = ParseHex(c["target"].getValStr());               // big-endian display hex
        if (tb.size() != 32) continue;
        std::reverse(tb.begin(), tb.end());
        std::memcpy(t.begin(), tb.data(), 32);
        cw.target = UintToArith256(t);
        work->by_algo[static_cast<uint8_t>(c["algo_id"].getInt<int>())] = std::move(cw);
    }
    if (work->by_algo.empty()) return false;
    std::lock_guard<std::mutex> lock(m_work_mutex);
    m_work = std::move(work);
    return true;
}

bool Client::HttpRequest(const std::string& method, const std::string& path, const std::string& body,
                         std::string& response_body, int& status) const
{
    status = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
#ifdef WIN32
    DWORD tv = HTTP_TIMEOUT_SECONDS * 1000;   // milliseconds there, not a timeval
#else
    struct timeval tv{HTTP_TIMEOUT_SECONDS, 0};
#endif
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(m_port);
    inet_pton(AF_INET, m_host.c_str(), &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        CloseFd(fd);
        return false;
    }

    // HTTP/1.0 + Connection: close → no chunked encoding, body ends at EOF.
    std::string req = method + " " + path + " HTTP/1.0\r\nHost: " + m_host + "\r\nConnection: close\r\n";
    if (!m_secret.empty()) req += "X-Aux-Secret: " + m_secret + "\r\n";
    if (method == "POST") {
        req += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;

    size_t sent = 0;
    while (sent < req.size()) {
        ssize_t n = send(fd, req.data() + sent, req.size() - sent, 0);
        if (n <= 0) { CloseFd(fd); return false; }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[8192];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (raw.size() > MAX_RESPONSE_BYTES) { CloseFd(fd); return false; }
    }
    CloseFd(fd);

    auto sp = raw.find(' ');
    auto hdr_end = raw.find("\r\n\r\n");
    if (raw.compare(0, 5, "HTTP/") != 0 || sp == std::string::npos || hdr_end == std::string::npos) return false;
    status = std::atoi(raw.c_str() + sp + 1);
    response_body = raw.substr(hdr_end + 4);
    return true;
}

} // namespace genesis_aux
