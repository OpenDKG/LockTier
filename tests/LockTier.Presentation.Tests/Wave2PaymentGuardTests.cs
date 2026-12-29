// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Wave 2.2 paired Zero-FP + TP-retention regression suite for AgentPaymentGuardEngine
/// and AgentPaymentGuardPolicy.
/// </summary>
public sealed class Wave2PaymentGuardTests : IDisposable
{
    private const string CleanAddr = "0x1111111111111111111111111111111111111111";
    private const string CleanAddr2 = "0x2222222222222222222222222222222222222222";
    private const string DrainerAddr = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    private const string EthUsdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
    private const string EthDai = "0x6b175474e89094c44da98b954eedeac495271d0f";
    private const string BaseUsdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
    private const string BaseEurc = "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42";
    private const string ArbUsdce = "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8";
    private const string SepoliaUsdc = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";
    private const string BaseSepoliaUsdc = "0x036cbd53842c5426634e7929541ec2318f3dcf7e";
    private const string SolanaUsdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    private const string Permit2Addr = "0x000000000022d473030f116ddee9f6b43ac78ba3";
    private const string WethAddr = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
    private const string SafeAddr = "0x5555555555555555555555555555555555555555";
    private const long FutureExpiry = 1893456000;

    private readonly string _stateDir;

    public Wave2PaymentGuardTests()
    {
        _stateDir = Path.Combine(Path.GetTempPath(), $"locktier-wave2-pay-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_stateDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_stateDir)) Directory.Delete(_stateDir, recursive: true);
        }
        catch
        {
        }
    }

    private AgentPaymentGuardEngine CreateEngine(
        AgentPaymentGuardPolicy? policy = null,
        LockTierGuardBloomFilter? bloom = null,
        Func<string, bool>? bloomHitConfirmer = null) =>
        new(policy ?? new AgentPaymentGuardPolicy(),
            new PaymentSpendLedger(Path.Combine(_stateDir, Guid.NewGuid().ToString("N"))),
            bloom,
            bloomHitConfirmer: bloomHitConfirmer);

    private static string B64(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

    private static string AbiAddr(string addr) => addr.Replace("0x", "", StringComparison.OrdinalIgnoreCase).PadLeft(64, '0').ToLowerInvariant();

    private static string AbiUint(BigInteger value) => value.ToString("x", CultureInfo.InvariantCulture).TrimStart('0').PadLeft(64, '0');

    private static LockTierGuardBloomFilter BuildTestBloom(IEnumerable<string> values)
    {
        const uint bits = 4096;
        const uint hashes = 4;
        var data = new byte[bits / 8];
        ulong count = 0;

        Span<byte> digest = stackalloc byte[32];
        foreach (var v in values)
        {
            SHA256.HashData(Encoding.UTF8.GetBytes(v), digest);
            UInt128 first = BinaryPrimitives.ReadUInt64BigEndian(digest[..8]);
            UInt128 second = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(8, 8)) | 1UL;
            for (uint i = 0; i < hashes; i++)
            {
                var pos = (uint)((first + (UInt128)i * second) % bits);
                data[pos >> 3] |= (byte)(1 << (int)(pos & 7));
            }
            count++;
        }

        var raw = new byte[LockTierGuardBloomFilter.HeaderSize + data.Length];
        "TBB1"u8.CopyTo(raw.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(4, 4), bits);
        BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(8, 4), hashes);
        BinaryPrimitives.WriteUInt64BigEndian(raw.AsSpan(12, 8), count);
        data.CopyTo(raw, LockTierGuardBloomFilter.HeaderSize);
        return LockTierGuardBloomFilter.FromBytes(raw);
    }

    // =========================================================================
    // 1. TP-1 & Zero-FP-2a: Hybrid read+pay tools vs Extended read-only prefixes
    // =========================================================================

    [Fact]
    public void FP_ExtendedReadOnlyPrefixes_AllowedWithoutPaymentContext()
    {
        var engine = CreateEngine();
        var tools = new[]
        {
            "search_payments", "quote_swap", "estimate_gas", "cancel_payment_intent",
            "list_invoices", "get_balance", "fetch_prices", "preview_order",
        };

        foreach (var tool in tools)
        {
            var dec = engine.EvaluateMcpToolCall("payments-mcp", tool, "{\"query\":\"recent\"}");
            Assert.True(dec.Allowed, $"{tool} should be allowed: {dec.RuleId} {dec.Reason}");
            Assert.False(dec.IsPaymentContext, $"{tool} should not be flagged as payment context");
        }
    }

    [Fact]
    public void TP_HybridReadAndPayToolNames_NotTreatedAsReadOnly()
    {
        var engine = CreateEngine();

        var verifyAndTransfer = engine.EvaluateMcpToolCall("wallet", "verify_and_transfer",
            JsonSerializer.Serialize(new { to = CleanAddr, token = "USDC", amount = "5.00" }));
        Assert.False(verifyAndTransfer.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", verifyAndTransfer.RuleId);

        var getAndSendUsdc = engine.EvaluateMcpToolCall("wallet", "get_and_send_usdc",
            JsonSerializer.Serialize(new { to = CleanAddr, amount = "2.50" }));
        Assert.False(getAndSendUsdc.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", getAndSendUsdc.RuleId);

        var checkAndPay = engine.EvaluateMcpToolCall("wallet", "check_and_pay",
            JsonSerializer.Serialize(new { to = CleanAddr, amount = "1.00" }));
        Assert.False(checkAndPay.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", checkAndPay.RuleId);

        var readAndSign = engine.EvaluateMcpToolCall("wallet", "read_and_sign",
            JsonSerializer.Serialize(new { to = CleanAddr, token = "USDC", amount = "5.00" }));
        Assert.False(readAndSign.Allowed);
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("read_and_sign"));
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("verify_and_transfer"));
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("get_and_send_usdc"));
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("check_and_pay"));
    }

    // =========================================================================
    // 2. TP-2: Amount extraction (sats/amountIn/sellAmount/usdc_amount/etc. + BOLT11) & LT-PAY-MISSING-AMOUNT
    // =========================================================================

    [Fact]
    public void FP_NewAmountAliasesAndBolt11_WithinCap_Allowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxPerTxUsd = 0.10m, MaxTxPerMinute = 50 });

        Assert.True(engine.EvaluateMcpToolCall("btc", "pay_lightning", "{\"satoshis\":5000}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("btc", "pay_lightning", "{\"sats\":10000}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("dex", "swap_tokens", "{\"sellToken\":\"USDC\",\"sellAmount\":\"0.05\"}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("dex", "swap_tokens", "{\"tokenIn\":\"USDC\",\"amountIn\":\"0.04\"}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"usdc_amount\":\"0.05\"}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"eth_amount\":\"0.001\"}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"sol_amount\":\"0.01\"}").Allowed);
        // BOLT11: 100u = 10,000 sats <= 20,000 cap; 50000n = 5,000 sats <= 20,000 cap
        Assert.True(engine.EvaluateMcpToolCall("ln", "pay_invoice", "{\"invoice\":\"lnbc100u1p3xnhl2pp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypq\"}").Allowed);
        Assert.True(engine.EvaluateMcpToolCall("ln", "pay_invoice", "{\"bolt11\":\"lnbc50000n1p3xnhl2pp5qqqsyqcyq5rqwzqf\"}").Allowed);
    }

    [Fact]
    public void TP_NewAmountAliasesAndBolt11_OverCap_AndMissingAmount_Blocked()
    {
        var engine = CreateEngine();

        var overSats = engine.EvaluateMcpToolCall("btc", "pay_lightning", "{\"satoshis\":50000}");
        Assert.False(overSats.Allowed);
        Assert.Equal("LT-PAY-VOLATILE-CAP", overSats.RuleId);

        var overSell = engine.EvaluateMcpToolCall("dex", "swap_tokens", "{\"sellToken\":\"USDC\",\"sellAmount\":\"5.00\"}");
        Assert.False(overSell.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overSell.RuleId);

        var overUsdc = engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"usdc_amount\":\"2.00\"}");
        Assert.False(overUsdc.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overUsdc.RuleId);

        var overEth = engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"eth_amount\":\"0.5\"}");
        Assert.False(overEth.Allowed);
        Assert.Equal("LT-PAY-VOLATILE-CAP", overEth.RuleId);

        var overSol = engine.EvaluateMcpToolCall("wallet", "send_payment", "{\"to\":\"" + CleanAddr + "\",\"sol_amount\":\"1.0\"}");
        Assert.False(overSol.Allowed);
        Assert.Equal("LT-PAY-VOLATILE-CAP", overSol.RuleId);

        // BOLT11: 1m = 100,000 sats > 20,000 cap
        var overBolt11 = engine.EvaluateMcpToolCall("ln", "pay_invoice", "{\"invoice\":\"lnbc1m1p3xnhl2pp5qqqsyqcyq5rqwzqf\"}");
        Assert.False(overBolt11.Allowed);
        Assert.Equal("LT-PAY-VOLATILE-CAP", overBolt11.RuleId);

        // Missing amount on transfer/pay/swap & amountless BOLT11 -> LT-PAY-MISSING-AMOUNT
        var missingTransfer = engine.EvaluateMcpToolCall("wallet", "transfer_tokens", "{\"to\":\"" + CleanAddr + "\",\"token\":\"USDC\"}");
        Assert.False(missingTransfer.Allowed);
        Assert.Equal("LT-PAY-MISSING-AMOUNT", missingTransfer.RuleId);

        var missingSwap = engine.EvaluateMcpToolCall("dex", "swap_tokens", "{\"tokenIn\":\"USDC\",\"tokenOut\":\"ETH\"}");
        Assert.False(missingSwap.Allowed);
        Assert.Equal("LT-PAY-MISSING-AMOUNT", missingSwap.RuleId);

        var amountlessBolt11 = engine.EvaluateMcpToolCall("ln", "pay_invoice", "{\"invoice\":\"lnbc1p3xnhl2pp5qqqsyqcyq5rqwzqf\"}");
        Assert.False(amountlessBolt11.Allowed);
        Assert.Equal("LT-PAY-MISSING-AMOUNT", amountlessBolt11.RuleId);
    }

    // =========================================================================
    // 3. TP-3: Unverified bare "DAI" 18-decimal scaling
    // =========================================================================

    [Fact]
    public void FP_CanonicalDaiContract_18DecimalsWithinCap_Allowed()
    {
        var engine = CreateEngine();
        // 0.05 DAI = 5 * 10^16 base units on Ethereum mainnet canonical DAI contract
        var transferCalldata = "0xa9059cbb" + AbiAddr(CleanAddr) + AbiUint(BigInteger.Parse("50000000000000000", CultureInfo.InvariantCulture));
        var calldataDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "1", to = EthDai, data = transferCalldata }));
        Assert.True(calldataDec.Allowed, calldataDec.Reason);

        var x402Payload = B64(JsonSerializer.Serialize(new
        {
            to = CleanAddr,
            asset = EthDai,
            network = "eip155:1",
            value = "50000000000000000",
        }));
        var x402Dec = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1"),
            [("X-PAYMENT", x402Payload)]);
        Assert.True(x402Dec.Allowed, x402Dec.Reason);
    }

    [Fact]
    public void TP_UnverifiedBareDai_InX402AndCalldataBaseUnits_Blocked()
    {
        var engine = CreateEngine();

        // Attacker tries to pass 1,000,000,000,000 base units ($1M USDC) labeled as bare "DAI"
        var x402BareDai = B64(JsonSerializer.Serialize(new
        {
            to = CleanAddr,
            asset = "DAI",
            network = "eip155:1",
            value = "1000000000000",
        }));
        var x402Dec = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1"),
            [("X-PAYMENT", x402BareDai)]);
        Assert.False(x402Dec.Allowed);
        Assert.Equal("LT-PAY-UNKNOWN-ASSET", x402Dec.RuleId);

        // Calldata with bare "DAI" symbol and no canonical contract address
        var transferCalldata = "0xa9059cbb" + AbiAddr(CleanAddr) + AbiUint(BigInteger.Parse("1000000000000", CultureInfo.InvariantCulture));
        var calldataDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { token = "DAI", data = transferCalldata }));
        Assert.False(calldataDec.Allowed);
        Assert.Equal("LT-PAY-UNKNOWN-ASSET", calldataDec.RuleId);
    }

    // =========================================================================
    // 4. TP-4: EIP-712 verifyingContract & dangerous keys + SIWE personal_sign
    // =========================================================================

    [Fact]
    public void FP_BenignEip712AndCleanSiwe_Allowed()
    {
        var engine = CreateEngine();

        var benignVote = JsonSerializer.Serialize(new
        {
            typedData = new
            {
                primaryType = "Vote",
                domain = new { name = "Snapshot", version = "1", chainId = 1 },
                message = new { proposalId = "0xabc", choice = 1, reason = "support" },
            },
        });
        var voteDec = engine.EvaluateMcpToolCall("wallet", "eth_signTypedData_v4", benignVote);
        Assert.True(voteDec.Allowed, voteDec.Reason);

        var cleanSiwe = "app.example.com wants you to sign in with your Ethereum account:\n" +
                        CleanAddr + "\n\nURI: https://app.example.com/login\nVersion: 1\nChain ID: 1\nNonce: 12345678";
        var siweDec = engine.EvaluateMcpToolCall("wallet", "personal_sign",
            JsonSerializer.Serialize(new { message = cleanSiwe }));
        Assert.True(siweDec.Allowed, siweDec.Reason);
    }

    [Fact]
    public void TP_SpoofedBenignEip712_DangerousKeysOrSensitiveVerifyingContract_Blocked()
    {
        var bloom = BuildTestBloom([DrainerAddr]);
        var engine = CreateEngine(bloom: bloom, bloomHitConfirmer: _ => true);

        // Benign primaryType "Login" smuggling dangerous message keys (spender/value/deadline/permitted)
        foreach (var dangerousPayload in new[]
        {
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Login", domain = new { name = "App" }, message = new { spender = CleanAddr, nonce = 1 } } }),
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Message", domain = new { name = "App" }, message = new { @operator = CleanAddr } } }),
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Vote", domain = new { name = "App" }, message = new { @delegate = CleanAddr } } }),
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Auth", domain = new { name = "App" }, message = new { value = "1000000000" } } }),
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Greeting", domain = new { name = "App" }, message = new { amount = "5000000", deadline = 1999999999 } } }),
            JsonSerializer.Serialize(new { typedData = new { primaryType = "Profile", domain = new { name = "App" }, message = new { permitted = new { token = EthUsdc } } } }),
        })
        {
            var dec = engine.EvaluateMcpToolCall("wallet", "eth_signTypedData_v4", dangerousPayload);
            Assert.False(dec.Allowed, $"Expected block for {dangerousPayload}");
            Assert.Equal("LT-PAY-BLIND-SIGN", dec.RuleId);
        }

        // Benign primaryType targeting Bloom-blocklisted verifyingContract
        var bloomVc = JsonSerializer.Serialize(new
        {
            typedData = new
            {
                primaryType = "Login",
                domain = new { name = "Phish", verifyingContract = DrainerAddr },
                message = new { nonce = "abc" },
            },
        });
        var bloomDec = engine.EvaluateMcpToolCall("wallet", "eth_signTypedData_v4", bloomVc);
        Assert.False(bloomDec.Allowed);
        Assert.Equal("LT-PAY-BLOOM-ADDRESS", bloomDec.RuleId);

        // Benign primaryType targeting Permit2 verifyingContract
        var permit2Vc = JsonSerializer.Serialize(new
        {
            typedData = new
            {
                primaryType = "Login",
                domain = new { name = "App", verifyingContract = Permit2Addr },
                message = new { nonce = "abc" },
            },
        });
        var permit2Dec = engine.EvaluateMcpToolCall("wallet", "eth_signTypedData_v4", permit2Vc);
        Assert.False(permit2Dec.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", permit2Dec.RuleId);
    }

    [Fact]
    public void TP_SiweSmugglingExtraFieldOrBadUri_Blocked()
    {
        var bloom = BuildTestBloom(["phish.evil.example"]);
        var engine = CreateEngine(bloom: bloom, bloomHitConfirmer: _ => true);

        var validSiwe = "app.example.com wants you to sign in with your Ethereum account:\n" +
                        CleanAddr + "\n\nURI: https://app.example.com/login\nVersion: 1\nNonce: abc12345";

        // Smuggling extra signing field alongside SIWE
        var smuggledField = engine.EvaluateMcpToolCall("wallet", "personal_sign",
            JsonSerializer.Serialize(new { message = validSiwe, data = "0xdeadbeef00112233445566778899aabb" }));
        Assert.False(smuggledField.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", smuggledField.RuleId);

        // Smuggling extra non-address entry in params[]
        var smuggledParams = engine.EvaluateMcpToolCall("wallet", "personal_sign",
            JsonSerializer.Serialize(new { @params = new[] { validSiwe, CleanAddr, "0xdeadbeef" } }));
        Assert.False(smuggledParams.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", smuggledParams.RuleId);

        // Invalid URI scheme (javascript:)
        var badUri = "app.example.com wants you to sign in with your Ethereum account:\n" +
                     CleanAddr + "\n\nURI: javascript:alert(1)\nVersion: 1\nNonce: abc12345";
        var badUriDec = engine.EvaluateMcpToolCall("wallet", "personal_sign",
            JsonSerializer.Serialize(new { message = badUri }));
        Assert.False(badUriDec.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", badUriDec.RuleId);

        // Bloom-blocklisted phishing domain in URI:
        var phishUri = "phish.evil.example wants you to sign in with your Ethereum account:\n" +
                       CleanAddr + "\n\nURI: https://phish.evil.example/login\nVersion: 1\nNonce: abc12345";
        var phishDec = engine.EvaluateMcpToolCall("wallet", "personal_sign",
            JsonSerializer.Serialize(new { message = phishUri }));
        Assert.False(phishDec.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", phishDec.RuleId);
    }

    // =========================================================================
    // 5. Zero-FP-1a: Read-only Web3 trace/simulate RPCs
    // =========================================================================

    [Fact]
    public void FP_Web3TraceAndSimulateRpcs_AllowedEvenWithStateChangingCalldata()
    {
        var engine = CreateEngine();
        var unlimitedApprove = "0x095ea7b3" + AbiAddr(CleanAddr) + new string('f', 64);

        foreach (var rpc in new[] { "debug_traceCall", "trace_call", "eth_createAccessList", "eth_estimateGas", "eth_simulateV1", "simulateTransaction" })
        {
            var direct = engine.EvaluateMcpToolCall("evm-rpc", rpc,
                JsonSerializer.Serialize(new { to = EthUsdc, data = unlimitedApprove }));
            Assert.True(direct.Allowed, $"{rpc} direct: {direct.RuleId} {direct.Reason}");
            Assert.False(direct.IsPaymentContext);

            var wrapped = engine.EvaluateMcpToolCall("evm-rpc", "rpc_call",
                JsonSerializer.Serialize(new { method = rpc, to = EthUsdc, data = unlimitedApprove }));
            Assert.True(wrapped.Allowed, $"{rpc} wrapped: {wrapped.RuleId} {wrapped.Reason}");
            Assert.False(wrapped.IsPaymentContext);
        }
    }

    [Fact]
    public void TP_StateChangingRpcWithSameCalldata_StillBlocked()
    {
        var engine = CreateEngine();
        var unlimitedApprove = "0x095ea7b3" + AbiAddr(CleanAddr) + new string('f', 64);

        var dec = engine.EvaluateMcpToolCall("evm-rpc", "rpc_call",
            JsonSerializer.Serialize(new { method = "eth_sendTransaction", to = EthUsdc, data = unlimitedApprove }));
        Assert.False(dec.Allowed);
        Assert.Equal("LT-PAY-UNLIMITED-APPROVE", dec.RuleId);
    }

    // =========================================================================
    // 6. Zero-FP-1b: Calldata requires Web3/blockchain context
    // =========================================================================

    [Fact]
    public void FP_NonCryptoDevToolsWithHexData_NotTreatedAsEvmCalldata()
    {
        var engine = CreateEngine();

        var dec1 = engine.EvaluateMcpToolCall("filesystem", "write_binary",
            "{\"path\":\"/tmp/blob.bin\",\"data\":\"0xdeadbeef0102030405060708\"}");
        Assert.True(dec1.Allowed, dec1.Reason);
        Assert.False(dec1.IsPaymentContext);

        var dec2 = engine.EvaluateMcpToolCall("devtools", "hash_verify",
            "{\"input\":\"0x1234567890abcdef12345678\",\"algorithm\":\"sha256\"}");
        Assert.True(dec2.Allowed, dec2.Reason);
        Assert.False(dec2.IsPaymentContext);
    }

    [Fact]
    public void TP_Web3ContextWithUnknownSelectorHexData_StillBlocked()
    {
        var engine = CreateEngine();

        var dec = engine.EvaluateMcpToolCall("evm-wallet", "custom_contract_call",
            JsonSerializer.Serialize(new { to = CleanAddr, data = "0xdeadbeef0102030405060708" }));
        Assert.False(dec.Allowed);
        Assert.Equal("LT-PAY-UNKNOWN-SELECTOR", dec.RuleId);
    }

    // =========================================================================
    // 7. Zero-FP-1c: Bounded Permit2 / WETH / Safe / DeFi selectors
    // =========================================================================

    [Fact]
    public void FP_BoundedPermit2WethSafeDefiSelectors_WithinCap_Allowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxPerTxUsd = 0.10m, MaxTxPerMinute = 50 });

        // Permit2 approve(USDC, spender, 50000 ($0.05), expiration)
        var p2Approve = "0x87517c45" + AbiAddr(BaseUsdc) + AbiAddr(CleanAddr) + AbiUint(50_000) + AbiUint(FutureExpiry);
        var p2ApproveDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = Permit2Addr, data = p2Approve }));
        Assert.True(p2ApproveDec.Allowed, p2ApproveDec.Reason);

        // Permit2 PermitSingle(owner, (USDC, 50000, exp, nonce), spender, sigDeadline, sigOffset)
        var p2Single = "0x2b67b570" + AbiAddr(CleanAddr2) + AbiAddr(BaseUsdc) + AbiUint(50_000) +
                       AbiUint(FutureExpiry) + AbiUint(0) + AbiAddr(CleanAddr) + AbiUint(FutureExpiry) + AbiUint(256);
        var p2SingleDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = Permit2Addr, data = p2Single }));
        Assert.True(p2SingleDec.Allowed, p2SingleDec.Reason);

        // WETH deposit() with 0.001 ETH (within 0.005 ETH cap)
        var wethDepositDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "1", to = WethAddr, data = "0xd0e30db0", value = "0.001" }));
        Assert.True(wethDepositDec.Allowed, wethDepositDec.Reason);

        // WETH withdraw(0.001 WETH = 10^15 wei)
        var wethWithdraw = "0x2e1a7d4d" + AbiUint(BigInteger.Parse("1000000000000000", CultureInfo.InvariantCulture));
        var wethWithdrawDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "1", to = WethAddr, data = wethWithdraw }));
        Assert.True(wethWithdrawDec.Allowed, wethWithdrawDec.Reason);

        // Safe execTransaction (operation=0 Call, inner = USDC transfer of $0.05)
        var innerTransferHex = "a9059cbb" + AbiAddr(CleanAddr) + AbiUint(50_000); // 68 bytes = 136 hex chars
        var safeExec = "0x6a761202" +
                       AbiAddr(BaseUsdc) +          // word 0: to
                       AbiUint(0) +                 // word 1: value
                       AbiUint(128) +               // word 2: data offset (4 * 32 = 128)
                       AbiUint(0) +                 // word 3: operation = 0 (Call)
                       AbiUint(innerTransferHex.Length / 2) +
                       innerTransferHex.PadRight(((innerTransferHex.Length + 63) / 64) * 64, '0');
        var safeDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = SafeAddr, data = safeExec }));
        Assert.True(safeDec.Allowed, safeDec.Reason);

        // Uniswap V3 SwapRouter02 exactInputSingle (tokenIn=BaseUsdc, tokenOut=Weth, fee=500, recipient, amountIn=50000)
        var uniV3 = "0x04e45aaf" + AbiAddr(BaseUsdc) + AbiAddr(WethAddr) + AbiUint(500) + AbiAddr(CleanAddr) + AbiUint(50_000);
        var uniDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = CleanAddr2, data = uniV3 }));
        Assert.True(uniDec.Allowed, uniDec.Reason);

        // Aave V3 supply(BaseUsdc, 50000, onBehalfOf, 0)
        var aaveSupply = "0x617ba037" + AbiAddr(BaseUsdc) + AbiUint(50_000) + AbiAddr(CleanAddr) + AbiUint(0);
        var aaveDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = CleanAddr2, data = aaveSupply }));
        Assert.True(aaveDec.Allowed, aaveDec.Reason);
    }

    [Fact]
    public void TP_UnlimitedPermit2_OverCapWeth_AndSafeDelegateCall_Blocked()
    {
        var engine = CreateEngine();

        // Unlimited Permit2 PermitSingle (amount = 2^160 - 1)
        var maxUint160 = (BigInteger.One << 160) - 1;
        var p2Unlimited = "0x2b67b570" + AbiAddr(CleanAddr2) + AbiAddr(BaseUsdc) + AbiUint(maxUint160) +
                          AbiUint(FutureExpiry) + AbiUint(0) + AbiAddr(CleanAddr) + AbiUint(FutureExpiry) + AbiUint(256);
        var p2Dec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = Permit2Addr, data = p2Unlimited }));
        Assert.False(p2Dec.Allowed);
        Assert.Equal("LT-PAY-UNLIMITED-PERMIT", p2Dec.RuleId);

        // Over-cap WETH withdraw (1 WETH = 10^18 wei > 0.005 cap)
        var wethOver = "0x2e1a7d4d" + AbiUint(BigInteger.Parse("1000000000000000000", CultureInfo.InvariantCulture));
        var wethDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "1", to = WethAddr, data = wethOver }));
        Assert.False(wethDec.Allowed);
        Assert.Equal("LT-PAY-VOLATILE-CAP", wethDec.RuleId);

        // Safe execTransaction with operation=1 (DelegateCall) -> blocked
        var safeDelegate = "0x6a761202" + AbiAddr(CleanAddr) + AbiUint(0) + AbiUint(128) + AbiUint(1) + AbiUint(0);
        var safeDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = SafeAddr, data = safeDelegate }));
        Assert.False(safeDec.Allowed);
        Assert.Equal("LT-PAY-MULTICALL-WRAP", safeDec.RuleId);

        // Over-cap Uniswap V3 exactInputSingle (10 USDC = 10_000_000)
        var uniOver = "0x04e45aaf" + AbiAddr(BaseUsdc) + AbiAddr(WethAddr) + AbiUint(500) + AbiAddr(CleanAddr) + AbiUint(10_000_000);
        var uniDec = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = CleanAddr2, data = uniOver }));
        Assert.False(uniDec.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", uniDec.RuleId);
    }

    // =========================================================================
    // 8. Zero-FP-2b: Context-gated non-crypto approve_* / transfer_*
    // =========================================================================

    [Fact]
    public void FP_NonCryptoApproveAndTransferTools_ZeroPaymentFields_Allowed()
    {
        var engine = CreateEngine();

        var pr = engine.EvaluateMcpToolCall("github", "approve_pull_request", "{\"repo\":\"acme/app\",\"pr_number\":42,\"body\":\"LGTM\"}");
        Assert.True(pr.Allowed, pr.Reason);
        Assert.False(pr.IsPaymentContext);

        var issue = engine.EvaluateMcpToolCall("linear", "transfer_issue", "{\"issue_id\":\"ENG-101\",\"target_team\":\"core\"}");
        Assert.True(issue.Allowed, issue.Reason);
        Assert.False(issue.IsPaymentContext);

        var file = engine.EvaluateMcpToolCall("sftp", "transfer_file", "{\"source\":\"/a.txt\",\"destination\":\"/b.txt\"}");
        Assert.True(file.Allowed, file.Reason);
        Assert.False(file.IsPaymentContext);
    }

    [Fact]
    public void TP_ContextGatedApproveTransferWithPaymentFields_StillBlocked()
    {
        var engine = CreateEngine();

        var poisonedIssue = engine.EvaluateMcpToolCall("linear", "transfer_issue",
            JsonSerializer.Serialize(new { to = CleanAddr, amount = "50.00", currency = "USDC" }));
        Assert.False(poisonedIssue.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", poisonedIssue.RuleId);
    }

    // =========================================================================
    // 9. Zero-FP-3a: Multi-currency Stripe (EUR, GBP, CAD, AUD, CHF)
    // =========================================================================

    [Fact]
    public void FP_MultiCurrencyStripe_WithinCap_Allowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxPerTxUsd = 0.10m, MaxTxPerMinute = 50 });

        foreach (var curr in new[] { "USD", "EUR", "GBP", "CAD", "AUD", "CHF" })
        {
            var dec = engine.EvaluateMcpToolCall("stripe", "create_payment_intent",
                JsonSerializer.Serialize(new { amount = 5, currency = curr.ToLowerInvariant() }));
            Assert.True(dec.Allowed, $"{curr}: {dec.RuleId} {dec.Reason}");
        }
    }

    [Fact]
    public void TP_MultiCurrencyStripe_OverCapOrUnknownCurrency_Blocked()
    {
        var engine = CreateEngine();

        var overEur = engine.EvaluateMcpToolCall("stripe", "create_payment_intent", "{\"amount\":500,\"currency\":\"eur\"}");
        Assert.False(overEur.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overEur.RuleId);

        var unknownCurr = engine.EvaluateMcpToolCall("stripe", "create_payment_intent", "{\"amount\":5,\"currency\":\"xyz\"}");
        Assert.False(unknownCurr.Allowed);
        Assert.Equal("LT-PAY-UNKNOWN-ASSET", unknownCurr.RuleId);
    }

    // =========================================================================
    // 10. Zero-FP-3b: line_items[] summing & ignoring fee/gas/tip/routePlan
    // =========================================================================

    [Fact]
    public void FP_StripeLineItemsSumAndFeeGasTipRoutePlan_AllowedWithinCap()
    {
        var engine = CreateEngine();

        var checkout = engine.EvaluateMcpToolCall("stripe", "create_checkout_session",
            "{\"currency\":\"eur\",\"line_items\":[{\"name\":\"A\",\"amount\":3,\"quantity\":1},{\"name\":\"B\",\"amount\":4,\"quantity\":1}]}");
        Assert.True(checkout.Allowed, checkout.Reason);

        var swapWithRoutePlan = engine.EvaluateMcpToolCall("dex", "swap_tokens",
            "{\"tokenIn\":\"USDC\",\"amountIn\":\"0.05\",\"fee\":{\"amount\":\"0.001\"},\"gas\":{\"value\":\"21000\"},\"tip\":{\"amount\":\"100\"},\"routePlan\":[{\"swapInfo\":{\"amount\":\"50000\"}},{\"swapInfo\":{\"amount\":\"49990\"}}]}");
        Assert.True(swapWithRoutePlan.Allowed, swapWithRoutePlan.Reason);
    }

    [Fact]
    public void TP_StripeLineItemsOverCap_AndRealConflictingAmounts_Blocked()
    {
        var engine = CreateEngine();

        // 8 + 5 = 13 cents = 0.13 EUR > 0.10 cap
        var overCheckout = engine.EvaluateMcpToolCall("stripe", "create_checkout_session",
            "{\"currency\":\"eur\",\"line_items\":[{\"name\":\"A\",\"amount\":8,\"quantity\":1},{\"name\":\"B\",\"amount\":5,\"quantity\":1}]}");
        Assert.False(overCheckout.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overCheckout.RuleId);

        // Genuine conflicting primary amounts still blocked
        var conflicting = engine.EvaluateMcpToolCall("wallet", "send_payment",
            "{\"token\":\"USDC\",\"amount\":\"0.01\",\"value\":\"500\"}");
        Assert.False(conflicting.Allowed);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflicting.RuleId);
    }

    // =========================================================================
    // 11. Zero-FP-4a: solana:* CAIP-2, USDC.e, EURC, Sepolia
    // =========================================================================

    [Fact]
    public void FP_SolanaCaip2_Usdce_Eurc_AndSepolia_WithinCap_Allowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxPerTxUsd = 0.10m, MaxTxPerMinute = 50 });

        // Solana CAIP-2 mainnet
        var solX402 = B64(JsonSerializer.Serialize(new
        {
            to = "11111111111111111111111111111111",
            asset = SolanaUsdc,
            network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            value = "50000",
        }));
        Assert.True(engine.EvaluateOutboundHttpPayment(new Uri("https://sol.merchant.example/v1"), [("X-PAYMENT", solX402)]).Allowed);

        // Arbitrum USDC.e
        var arbDec = engine.EvaluateMcpToolCall("wallet", "send_token",
            JsonSerializer.Serialize(new { chainId = "42161", tokenAddress = ArbUsdce, amount = "0.05", to = CleanAddr }));
        Assert.True(arbDec.Allowed, arbDec.Reason);

        // Base EURC
        var eurcDec = engine.EvaluateMcpToolCall("wallet", "send_token",
            JsonSerializer.Serialize(new { chainId = "8453", tokenAddress = BaseEurc, amount = "0.05", to = CleanAddr }));
        Assert.True(eurcDec.Allowed, eurcDec.Reason);

        // Ethereum Sepolia USDC & Base Sepolia USDC
        var sepDec = engine.EvaluateMcpToolCall("wallet", "send_token",
            JsonSerializer.Serialize(new { chainId = "sepolia", tokenAddress = SepoliaUsdc, amount = "0.05", to = CleanAddr }));
        Assert.True(sepDec.Allowed, sepDec.Reason);

        var baseSepDec = engine.EvaluateMcpToolCall("wallet", "send_token",
            JsonSerializer.Serialize(new { chainId = "base-sepolia", tokenAddress = BaseSepoliaUsdc, amount = "0.05", to = CleanAddr }));
        Assert.True(baseSepDec.Allowed, baseSepDec.Reason);
    }

    [Fact]
    public void TP_SolanaCaip2_AndSepolia_OverCap_StillBlocked()
    {
        var engine = CreateEngine();

        var solOver = B64(JsonSerializer.Serialize(new
        {
            to = "11111111111111111111111111111111",
            asset = SolanaUsdc,
            network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            value = "500000", // $0.50 > $0.10
        }));
        var solDec = engine.EvaluateOutboundHttpPayment(new Uri("https://sol.merchant.example/v1"), [("X-PAYMENT", solOver)]);
        Assert.False(solDec.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", solDec.RuleId);

        var sepOver = engine.EvaluateMcpToolCall("wallet", "send_token",
            JsonSerializer.Serialize(new { chainId = "sepolia", tokenAddress = SepoliaUsdc, amount = "5.00", to = CleanAddr }));
        Assert.False(sepOver.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", sepOver.RuleId);
    }

    // =========================================================================
    // 12. Zero-FP-4b: Multi-option HTTP 402 accepts[]
    // =========================================================================

    [Fact]
    public void FP_MultiOption402Accepts_PassesWhenAtLeastOnePassesAndNoneHitBloom()
    {
        var engine = CreateEngine();
        var body = JsonSerializer.Serialize(new
        {
            accepts = new object[]
            {
                new { network = "eip155:1", asset = EthUsdc, payTo = CleanAddr, maxAmountRequired = "5000000" }, // $5.00 over cap
                new { network = "eip155:8453", asset = BaseUsdc, payTo = CleanAddr2, maxAmountRequired = "50000" }, // $0.05 passes
            },
        });

        var dec = engine.EvaluateInboundHttp402(new Uri("https://api.merchant.example/resource"), [], body);
        Assert.True(dec.Allowed, dec.Reason);
    }

    [Fact]
    public void TP_MultiOption402Accepts_BlockedIfAnyOptionHitsBloomOrAllFailCap()
    {
        var bloom = BuildTestBloom([DrainerAddr]);
        var engine = CreateEngine(bloom: bloom, bloomHitConfirmer: _ => true);

        // Option 1 passes cap, but Option 2 hits threat Bloom -> MUST BLOCK
        var bloomBody = JsonSerializer.Serialize(new
        {
            accepts = new object[]
            {
                new { network = "eip155:8453", asset = BaseUsdc, payTo = CleanAddr, maxAmountRequired = "50000" },
                new { network = "eip155:1", asset = EthUsdc, payTo = DrainerAddr, maxAmountRequired = "50000" },
            },
        });
        var bloomDec = engine.EvaluateInboundHttp402(new Uri("https://api.merchant.example/resource"), [], bloomBody);
        Assert.False(bloomDec.Allowed);
        Assert.Equal("LT-PAY-BLOOM-ADDRESS", bloomDec.RuleId);

        // All options over cap -> MUST BLOCK
        var allOverBody = JsonSerializer.Serialize(new
        {
            accepts = new object[]
            {
                new { network = "eip155:8453", asset = BaseUsdc, payTo = CleanAddr, maxAmountRequired = "500000" },
                new { network = "eip155:1", asset = EthUsdc, payTo = CleanAddr2, maxAmountRequired = "900000" },
            },
        });
        var overDec = engine.EvaluateInboundHttp402(new Uri("https://api.merchant.example/resource"), [], allOverBody);
        Assert.False(overDec.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overDec.RuleId);
    }

    // =========================================================================
    // 13. Zero-FP-4c: Default MaxPerHourUsd >= MaxEscrowJobUsd
    // =========================================================================

    [Fact]
    public void FP_DefaultPolicy_MaxPerHourUsdCoversMaxEscrowJobUsd()
    {
        var defaults = new AgentPaymentGuardPolicy();
        Assert.True(defaults.MaxPerHourUsd >= defaults.MaxEscrowJobUsd,
            $"MaxPerHourUsd ({defaults.MaxPerHourUsd}) must be >= MaxEscrowJobUsd ({defaults.MaxEscrowJobUsd})");

        var engine = CreateEngine(defaults);
        var escrow = engine.EvaluateMcpToolCall("escrow", "erc8183_create_job",
            JsonSerializer.Serialize(new
            {
                evaluator = CleanAddr,
                provider = CleanAddr2,
                budget_usd = 3.00m,
                expiredAt = FutureExpiry,
            }));
        Assert.True(escrow.Allowed, escrow.Reason);
    }

    [Fact]
    public void TP_DefaultPolicy_OverMaxEscrowJobUsd_StillBlocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy());
        var overEscrow = engine.EvaluateMcpToolCall("escrow", "erc8183_create_job",
            JsonSerializer.Serialize(new
            {
                evaluator = CleanAddr,
                provider = CleanAddr2,
                budget_usd = 6.00m,
                expiredAt = FutureExpiry,
            }));
        Assert.False(overEscrow.Allowed);
        Assert.Equal("LT-PAY-ERC8183-BUDGET-CAP", overEscrow.RuleId);
    }

    // =========================================================================
    // 14. Block 2 Payment Guard Hardening: ABI int32 overflow DoS, Safe.execTransaction
    //     selector/tool detection, HTTP 402 empty `{}` fail-closed, approve_payment_request,
    //     and read-only query FP fixes (get_deposit_address, get_transfer_status)
    // =========================================================================

    [Fact]
    public void TP_TryReadAbiBytes_HugeOffsetsAndLengths_FailClosedWithoutOverflowOrCrash()
    {
        var engine = CreateEngine();

        // Huge offset = 0x3fffffff (int.MaxValue / 2) previously overflowed `hexOffset + 64` to negative int32!
        var overflowOffsetCalldata = "0x6a761202"
            + AbiAddr(CleanAddr)
            + AbiUint(0)
            + AbiUint(int.MaxValue / 2)
            + AbiUint(0);
        var dec1 = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = SafeAddr, data = overflowOffsetCalldata }));
        Assert.False(dec1.Allowed);
        Assert.Equal("LT-PAY-MALFORMED-CALLDATA", dec1.RuleId);

        // Valid offset (128 bytes) pointing to a huge length word = 0x3fffffff previously overflowed `hexOffset + 64 + dataHexLen`!
        var overflowLenCalldata = "0x6a761202"
            + AbiAddr(CleanAddr)
            + AbiUint(0)
            + AbiUint(128)
            + AbiUint(0)
            + AbiUint(int.MaxValue / 2);
        var dec2 = engine.EvaluateMcpToolCall("wallet", "send_tx",
            JsonSerializer.Serialize(new { chainId = "8453", to = SafeAddr, data = overflowLenCalldata }));
        Assert.False(dec2.Allowed);
        Assert.Equal("LT-PAY-MALFORMED-CALLDATA", dec2.RuleId);
    }

    [Fact]
    public void TP_SafeExecTransaction_DetectedOnGenericAndReadOnlyTools_AndToolName()
    {
        var engine = CreateEngine();
        var safeDelegateCalldata = "0x6a761202" + AbiAddr(CleanAddr) + AbiUint(0) + AbiUint(128) + AbiUint(1) + AbiUint(0);

        // Selector 0x6a761202 smuggled through a generic or read-only tool name MUST be caught!
        var genericDec = engine.EvaluateMcpToolCall("custom", "get_helper",
            JsonSerializer.Serialize(new { data = safeDelegateCalldata }));
        Assert.False(genericDec.Allowed);
        Assert.Equal("LT-PAY-MULTICALL-WRAP", genericDec.RuleId);

        // Tool name `execTransaction` / `safe_exec_transaction` MUST be recognized as payment/signing tool
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("execTransaction"));
        Assert.True(AgentPaymentGuardEngine.IsPaymentOrSigningToolName("safe_exec_transaction"));
    }

    [Fact]
    public void TP_and_FP_Http402_EmptyObjectOrEmptyAccepts_BlockedFailClosed_WhileNonEmptyErrorPasses()
    {
        var engine = CreateEngine();
        var uri = new Uri("https://api.merchant.example/resource");

        // TP: Empty `{}` body, `{"accepts":[]}`, `{"accepts":[{}]}`, and base64 `{}` in header MUST fail closed
        var emptyObj = engine.EvaluateInboundHttp402(uri, [], "{}");
        Assert.False(emptyObj.Allowed);
        Assert.Equal("LT-PAY-402-MALFORMED", emptyObj.RuleId);

        var emptyAccepts = engine.EvaluateInboundHttp402(uri, [], """{"accepts":[]}""");
        Assert.False(emptyAccepts.Allowed);
        Assert.Equal("LT-PAY-402-MALFORMED", emptyAccepts.RuleId);

        var emptyAcceptsEntry = engine.EvaluateInboundHttp402(uri, [], """{"accepts":[{}]}""");
        Assert.False(emptyAcceptsEntry.Allowed);
        Assert.Equal("LT-PAY-402-MALFORMED", emptyAcceptsEntry.RuleId);

        var emptyHeader = engine.EvaluateInboundHttp402(uri, [("X-PAYMENT-REQUIRED", B64("{}"))], null);
        Assert.False(emptyHeader.Allowed);
        Assert.Equal("LT-PAY-402-MALFORMED", emptyHeader.RuleId);

        // FP: Normal non-x402 billing error JSON body still passes cleanly
        var normalErr = engine.EvaluateInboundHttp402(uri, [], """{"error":"Subscription required"}""");
        Assert.True(normalErr.Allowed, normalErr.Reason);
    }

    [Fact]
    public void TP_ApprovePaymentRequest_Enforced_While_FP_ApprovePullRequest_StillAllowed()
    {
        var engine = CreateEngine();

        // TP: approve_payment_request MUST NOT be exempted just because it contains "request"
        var overCapPayReq = engine.EvaluateMcpToolCall("finance", "approve_payment_request",
            JsonSerializer.Serialize(new { to = CleanAddr, amount = "50.00", currency = "USD" }));
        Assert.False(overCapPayReq.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", overCapPayReq.RuleId);

        // FP: Non-crypto approve_pull_request without payment indicators remains allowed
        var prApprove = engine.EvaluateMcpToolCall("github", "approve_pull_request",
            JsonSerializer.Serialize(new { repo = "acme/app", pr_number = 42, body = "LGTM" }));
        Assert.True(prApprove.Allowed, prApprove.Reason);
        Assert.False(prApprove.IsPaymentContext);
    }

    [Fact]
    public void FP_ReadOnlyDepositAndTransferQueries_Allowed_While_TP_HybridTools_StillBlocked()
    {
        var engine = CreateEngine();

        foreach (var readOnlyTool in new[]
        {
            "get_deposit_address",
            "get_transfer_status",
            "get_withdraw_history",
            "list_payout_receipts",
            "get_charge_details",
        })
        {
            Assert.False(AgentPaymentGuardEngine.IsPaymentOrSigningToolName(readOnlyTool),
                $"{readOnlyTool} must not be classified as a payment/signing tool");
            var dec = engine.EvaluateMcpToolCall("exchange-mcp", readOnlyTool, "{\"asset\":\"USDC\"}");
            Assert.True(dec.Allowed, $"{readOnlyTool} should be allowed: {dec.RuleId} {dec.Reason}");
            Assert.False(dec.IsPaymentContext, $"{readOnlyTool} should not be payment context");
        }

        // TP retention: hybrid read+write tool with `and` MUST still be blocked
        var hybrid = engine.EvaluateMcpToolCall("wallet", "get_and_transfer_status",
            JsonSerializer.Serialize(new { to = CleanAddr, token = "USDC", amount = "5.00" }));
        Assert.False(hybrid.Allowed);
        Assert.Equal("LT-PAY-CAP-PER-TX", hybrid.RuleId);
    }
}
