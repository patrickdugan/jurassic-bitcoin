// Replay a published input against its actual previous output with stock Core.
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script_error.h>
#include <streams.h>
#include <util/strencodings.h>

#include <fstream>
#include <iostream>
#include <stdexcept>

CTransaction ReadTx(const char* path)
{
    std::ifstream file(path);
    std::string hex;
    file >> hex;
    const auto bytes = TryParseHex<uint8_t>(hex);
    if (!bytes || bytes->empty()) throw std::runtime_error("invalid fixture");
    DataStream stream{*bytes};
    CMutableTransaction tx;
    stream >> TX_WITH_WITNESS(tx);
    if (!stream.empty()) throw std::runtime_error("trailing bytes");
    return CTransaction(tx);
}

int main(int argc, char** argv)
{
    if (argc != 3) return 2;
    auto lock = ReadTx(argv[1]);
    auto spend = ReadTx(argv[2]);
    if (spend.vin.size() != 1) return 2;
    const auto& input = spend.vin.front();
    if (input.prevout.hash != lock.GetHash()) return 2;
    const auto& prev = lock.vout.at(input.prevout.n);
    PrecomputedTransactionData data;
    data.Init(spend, {prev}, true);
    TransactionSignatureChecker checker(&spend, 0, prev.nValue, data, MissingDataBehavior::ASSERT_FAIL);
    const auto mandatory = MANDATORY_SCRIPT_VERIFY_FLAGS;
    struct Case { const char* name; unsigned flags; bool expected; };
    bool matched = true;
    std::cout << "lock " << lock.GetHash().GetHex() << "\nspend " << spend.GetHash().GetHex() << '\n';
    for (const auto& c : {Case{"consensus", mandatory, true},
                          Case{"standard", STANDARD_SCRIPT_VERIFY_FLAGS, false},
                          Case{"strictenc", mandatory | SCRIPT_VERIFY_STRICTENC, false},
                          Case{"cleanstack", mandatory | SCRIPT_VERIFY_CLEANSTACK, false},
                          Case{"nullfail", mandatory | SCRIPT_VERIFY_NULLFAIL, false},
                          Case{"const_scriptcode", mandatory | SCRIPT_VERIFY_CONST_SCRIPTCODE, false}}) {
        ScriptError error;
        bool ok = VerifyScript(input.scriptSig, prev.scriptPubKey, &input.scriptWitness, c.flags, checker, &error);
        std::cout << c.name << ' ' << (ok ? "accept" : "reject") << " | " << ScriptErrorString(error) << '\n';
        matched &= ok == c.expected;
    }
    return matched ? 0 : 1;
}
