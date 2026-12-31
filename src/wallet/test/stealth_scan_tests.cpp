// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <privacy/stealth.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <wallet/stealth_wallet.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(stealth_scan_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(a_stealth_payment_does_not_stop_the_node)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_REQUIRE(wallet.LoadWallet() == DBErrors::LOAD_OK);
    wallet.InitPrivacyManagers();
    CStealthAddressData addr;
    BOOST_REQUIRE(wallet.GetStealthAddressManager()->GenerateStealthAddress("a", addr));

    // The scanner assumes a view tag of 0, which one payment in 256 has.
    privacy::CStealthOutput out;
    do {
        CKey r;
        BOOST_REQUIRE(privacy::GenerateStealthDestination(addr.address, r, out));
    } while (out.ephemeral.viewTag != 0);

    CMutableTransaction tx;
    tx.vout.emplace_back(COIN, GetScriptForRawPubKey(out.oneTimePubKey));
    std::vector<unsigned char> data{'W', 'T', 'X', 'S'};
    data.insert(data.end(), out.ephemeral.ephemeralPubKey.begin(), out.ephemeral.ephemeralPubKey.end());
    tx.vout.emplace_back(0, CScript() << OP_RETURN << data);
    wallet.GetStealthAddressManager()->ScanTransactionForPayments(CTransaction(tx));
    BOOST_CHECK(true); // it used to abort above
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
