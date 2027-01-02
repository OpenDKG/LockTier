// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts.Threat;

namespace LockTier.Presentation;

public sealed record PaymentGuardDecision(
    bool Allowed,
    string RuleId,
    string Reason,
    bool IsPaymentContext = true,
    bool AuditedOnly = false);

public sealed record CanonicalStablecoinInfo(
    string ChainId,
    string ContractAddress,
    string Symbol,
    int Decimals);

/// <summary>
/// Deterministic, zero-telemetry, 100% non-custodial Agent Payment &amp; x402 Guard.
/// Embedded inside existing Layer 5 (AI Gateway) + Layer 6 (mcp-wrap) + Layer 4 (LockTierGuard Bloom).
/// Never stores private keys, never signs transactions, and never calls external price oracles.
/// </summary>
public sealed class AgentPaymentGuardEngine
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    // 2^255 threshold: any uint256 approval >= 2^255 (including MAX_UINT256 = 2^256 - 1) is treated as unlimited.
    private static readonly BigInteger UnlimitedApprovalThreshold = BigInteger.One << 255;

    // Canonical offline stablecoin registry: (normalized chainId, normalized contract) -> metadata (peg = $1.00).
    // Strictly enforces 6 vs 18 decimals offline without any telemetry or price oracle.
    private static readonly Dictionary<string, CanonicalStablecoinInfo> CanonicalStablecoinsByKey = BuildStablecoinRegistry();
    private static readonly Dictionary<string, CanonicalStablecoinInfo> CanonicalStablecoinsByAddress = BuildStablecoinAddressIndex();

    private static readonly HashSet<string> KnownStablecoinSymbols = new(StringComparer.OrdinalIgnoreCase)
    {
        "USDC", "USDC.e", "USDCe", "USDCE", "USDT", "DAI", "USDBC", "USDS", "PYUSD", "FDUSD", "FRAX", "EURC",
    };

    // Read-only RPC / wallet inspection tools that must NEVER trigger false positives.
    private static readonly HashSet<string> ReadOnlyToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_call", "eth_getbalance", "eth_estimategas", "eth_estimate_gas",
        "eth_simulatev1", "eth_simulate_v1", "eth_getblockbynumber", "eth_get_block_by_number",
        "eth_createaccesslist", "eth_create_access_list",
        "debug_tracecall", "debug_trace_call", "trace_call", "tracecall",
        "eth_gasprice", "eth_blocknumber", "eth_chainid", "eth_gettransactionbyhash",
        "eth_gettransactionreceipt", "eth_getcode", "eth_getlogs", "eth_getstorageat",
        "eth_gettransactioncount",
        "simulatetransaction", "simulate_transaction",
        "decoderawtransaction", "decode_raw_transaction",
        "listunspent", "list_unspent",
        "decodepayreq", "decode_payreq",
        "get_balance", "getbalance", "read_contract", "readcontract", "estimate_gas",
        "get_transaction", "gettransaction", "list_payments", "listpayments", "get_allowance",
        "getallowance", "get_token_balance", "gettokenbalance", "check_balance", "wallet_balance",
        "solana_getbalance", "get_account_info", "getaccountinfo",
        "get_job", "getjob", "list_jobs", "listjobs", "get_escrow_status",
        "get_session", "getsession", "list_sessions", "listsessions",
        "list_payment_intents", "listpaymentintents", "get_payment_intent", "getpaymentintent",
        "list_charges", "listcharges", "list_customers", "listcustomers",
        "get_customer", "getcustomer", "list_invoices", "listinvoices", "get_invoice", "getinvoice",
        "list_subscriptions", "listsubscriptions", "list_products", "listproducts", "list_prices", "listprices",
        "list_balance", "listbalance", "list_payouts", "listpayouts", "list_refunds", "listrefunds",
        "list_disputes", "listdisputes", "get_test_clock", "gettestclock",
    };

    private static readonly HashSet<string> Web3ReadOnlyRpcNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_call", "eth_estimategas", "eth_estimate_gas",
        "eth_simulatev1", "eth_simulate_v1", "eth_getblockbynumber", "eth_get_block_by_number",
        "eth_createaccesslist", "eth_create_access_list",
        "debug_tracecall", "debug_trace_call", "trace_call", "tracecall",
        "simulatetransaction", "simulate_transaction",
        "decoderawtransaction", "decode_raw_transaction",
        "listunspent", "list_unspent",
        "decodepayreq", "decode_payreq",
    };

    private static readonly HashSet<string> HybridPaymentOrSigningVerbs = new(StringComparer.OrdinalIgnoreCase)
    {
        "pay", "transfer", "send", "sign", "approve", "permit", "broadcast", "execute",
        "fund", "withdraw", "deposit", "mint", "burn", "settle", "charge", "payout", "delegate",
    };

    private static readonly string[] ReadOnlyToolPrefixes =
    [
        "get_", "list_", "decode_", "verify_", "search_", "quote_", "estimate_", "cancel_", "fetch_", "preview_",
    ];

    private static readonly HashSet<string> ReadOnlyQuerySuffixNouns = new(StringComparer.OrdinalIgnoreCase)
    {
        "address", "addresses", "status", "history", "details", "detail", "info", "list",
        "log", "logs", "receipt", "receipts", "record", "records", "summary", "report",
        "count", "id", "ids", "hash", "fee", "fees", "limit", "limits", "rate", "rates",
        "config", "settings", "metadata", "balance", "balances", "state", "result", "results",
        "proof", "nonce", "quote", "estimate", "preview", "event", "events", "instructions",
        "memo", "tag", "network", "networks", "method", "methods", "option", "options",
        "schedule", "url", "link", "qr", "code",
        "charge", "transfer", "payout", "deposit", "emails", "email", "message", "messages",
        "pr", "prs", "issue", "issues", "query", "sql", "task", "tasks",
    };

    private static readonly HashSet<string> HybridFinancialOrCryptoNouns = new(StringComparer.OrdinalIgnoreCase)
    {
        "pay", "payment", "payments", "crypto", "wallet", "token", "tokens",
        "usdc", "usdt", "eth", "sol", "btc", "wei", "gwei", "lamports",
        "erc20", "erc721", "erc8183", "escrow", "invoice", "invoices",
        "stripe", "x402", "l402", "mpp", "tx", "transaction", "transactions", "txns",
        "swap", "defi", "funds", "money", "usd", "eur", "fiat", "bank", "wire", "ach", "sepa",
        "card", "checkout", "billing", "subscription", "nft", "coin", "coins",
        "allowance", "spender", "permit", "multisig", "treasury", "vault",
        "stake", "staking", "bridge", "chain", "onchain", "blockchain", "web3",
        "evm", "solana", "bitcoin", "lightning", "sats", "satoshi",
        "fund", "withdraw", "mint", "burn", "settle", "payout",
    };

    private static bool ContainsHybridPaymentOrSigningVerb(string normalizedToolName, bool hasExternalCryptoOrPaymentSignal = false)
    {
        if (string.IsNullOrWhiteSpace(normalizedToolName)) return false;
        var tokens = normalizedToolName.Split('_', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 2) return false;

        var hasAndConjunction = false;
        var hasFinancialOrCryptoNoun = tokens.Any(t => HybridFinancialOrCryptoNouns.Contains(t));
        for (var i = 1; i < tokens.Length; i++)
        {
            var tok = tokens[i];
            if (tok is "and" or "then")
            {
                hasAndConjunction = true;
                continue;
            }

            if (HybridPaymentOrSigningVerbs.Contains(tok))
            {
                // Avoid false positives on benign phrases like "sign_in" / "sign_up" / "sign_out".
                if (tok == "sign" && i + 1 < tokens.Length && tokens[i + 1] is "in" or "up" or "out" or "off")
                {
                    continue;
                }

                // Avoid false positives on read-only query tools where a payment word is a noun modifier
                // followed by a read-only suffix noun (e.g. `get_deposit_address`, `get_transfer_status`,
                // `list_payout_history`) without an `and`/`then` execution conjunction.
                if (!hasAndConjunction && i + 1 < tokens.Length && ReadOnlyQuerySuffixNouns.Contains(tokens[^1]))
                {
                    continue;
                }

                // PAY-1: Only fire hybrid verb matching when paired with an explicit `and`/`then`
                // conjunction, a financial/crypto/wallet/payment noun, or external crypto/payment rail signals.
                if (!hasAndConjunction && !hasFinancialOrCryptoNoun && !hasExternalCryptoOrPaymentSignal)
                {
                    continue;
                }

                return true;
            }

            if (hasAndConjunction && tok == "swap")
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsWeb3ReadOnlyRpcName(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName)) return false;
        var clean = StripInvisibleChars(toolName).Trim();
        return Web3ReadOnlyRpcNames.Contains(clean) || Web3ReadOnlyRpcNames.Contains(NormalizeToolNameForLookup(clean));
    }

    private static bool IsStateChangingEvmCalldata(string calldata)
    {
        if (!calldata.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || calldata.Length < 10)
        {
            return false;
        }

        var selector = calldata.Substring(2, 8).ToLowerInvariant();
        return selector is SelectorApprove or SelectorIncreaseAllowance or SelectorSetApprovalForAll
                   or SelectorTransfer or SelectorTransferFrom
                   or SelectorPermitEip2612 or SelectorPermit2Approve or SelectorPermit2Single or SelectorPermit2Batch
                   or SelectorTransferWithAuth or SelectorReceiveWithAuth or SelectorTransferWithAuthBytes
                   or SelectorSafeExecTransaction
               || MulticallSelectors.Contains(selector);
    }

    private static bool IsReadOnlyToolName(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName)) return false;
        var clean = StripInvisibleChars(toolName).Trim();
        if (ReadOnlyToolNames.Contains(clean)) return true;
        var norm = NormalizeToolNameForLookup(clean);
        if (ReadOnlyToolNames.Contains(norm)) return true;
        if (ContainsHybridPaymentOrSigningVerb(norm)) return false;
        foreach (var prefix in ReadOnlyToolPrefixes)
        {
            if (norm.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    // Blind signing tool names (blocked when BlockBlindSigning=true unless structured EIP-712 preview is used).
    private static readonly HashSet<string> BlindSignToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_sign", "personal_sign", "sign_raw_message", "sign_raw", "sign_hash",
        "sign_message_raw", "blind_sign", "raw_sign",
    };

    // Canonicalized blind/signing tool tokens (lowercase snake_case after homoglyph/format folding):
    // legacy typed-data blind signing (v1/v2), Solana signing and transaction-authority spoofing.
    // Structured EIP-712 v3/v4 typed-data signing is inspected by primaryType/domain instead of blindly blocked.
    private static readonly HashSet<string> BlindSignNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_sign", "personal_sign", "sign_raw_message", "sign_raw", "sign_hash",
        "sign_message_raw", "blind_sign", "raw_sign",
        "eth_sign_typed_data", "eth_sign_typed_data_v1", "eth_sign_typed_data_v2",
        "sign_typed_data", "sign_typed_data_v1", "sign_typed_data_v2",
        "sign_all_transactions", "solana_sign_all_transactions",
        "solana_sign_and_send_transaction", "send_all_transactions",
    };

    // Structured EIP-712 v3/v4 typed-data signing tools: inspected by primaryType/domain so
    // risky approval/order signatures (Permit, PermitSingle, PermitBatch, OrderComponents, Seaport,
    // DelegateBySig, TransferWithAuthorization over cap) are blocked while benign governance votes
    // and login signatures are allowed.
    private static readonly HashSet<string> StructuredTypedDataNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_sign_typed_data_v3", "eth_sign_typed_data_v4",
        "sign_typed_data_v3", "sign_typed_data_v4",
    };

    private static readonly HashSet<string> RiskyTypedDataPrimaryTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Permit", "PermitSingle", "PermitBatch", "PermitTransferFrom",
        "PermitBatchTransferFrom", "PermitWitnessTransferFrom",
        "OrderComponents", "Order", "Seaport", "DelegateBySig", "Delegate",
        "SafeTx", "ReceiveWithAuthorization",
        "ForwardRequest", "UserOperation", "PackedUserOperation",
        "DutchOrder", "ExclusiveDutchOrder", "PriorityOrder", "BulkOrder", "MakerOrder",
    };

    private static readonly HashSet<string> BenignTypedDataPrimaryTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Login", "Auth", "Authentication", "SignIn", "SiweMessage", "Challenge",
        "Vote", "Ballot", "ProposalVote", "CastVote", "Snapshot", "Follow", "Profile",
        "Mail", "Message", "Greeting", "Ping", "Verify", "Verification",
    };

    // Generic non-crypto MCP tool names that must NOT trigger crypto/ERC-8183/MPP/authority blocks
    // unless at least one crypto/blockchain/payment rail indicator is present in arguments or serverId.
    private static readonly HashSet<string> ContextGatedGenericToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "set_owner", "update_authority", "set_quota", "fund_job", "escrow_job", "approve_expense",
    };

    private static readonly HashSet<string> NonCryptoApproveTransferNouns = new(StringComparer.OrdinalIgnoreCase)
    {
        "pull_request", "pr", "merge_request", "mr", "review", "comment", "commit",
        "deployment", "release", "workflow", "pipeline", "build",
        "issue", "ticket", "task", "epic", "project",
        "file", "files", "folder", "directory", "document", "doc",
        "repo", "repository", "branch", "team", "member", "user",
        "access", "request", "leave", "timeoff", "pto", "ownership", "lead", "deal", "call", "chat",
    };

    private static readonly HashSet<string> FinancialApproveTransferNouns = new(StringComparer.OrdinalIgnoreCase)
    {
        "payment", "payments", "pay", "fund", "funds", "token", "tokens", "usdc", "usdt",
        "eth", "sol", "btc", "tx", "transaction", "transactions", "invoice", "invoices",
        "escrow", "allowance", "spend", "payout", "payouts", "withdrawal", "withdraw",
        "deposit", "crypto", "wallet", "money", "cash", "usd", "eur", "charge", "refund",
        "transfer", "order", "session", "x402", "l402", "mpp",
    };

    private static bool IsContextGatedApproveOrTransferToolName(string normalizedName)
    {
        if (string.IsNullOrWhiteSpace(normalizedName)) return false;
        string remainder;
        if (normalizedName.StartsWith("approve_", StringComparison.Ordinal))
        {
            remainder = normalizedName["approve_".Length..];
        }
        else if (normalizedName.StartsWith("transfer_", StringComparison.Ordinal))
        {
            remainder = normalizedName["transfer_".Length..];
        }
        else if (normalizedName.Contains("_approve_", StringComparison.Ordinal))
        {
            remainder = normalizedName[(normalizedName.IndexOf("_approve_", StringComparison.Ordinal) + "_approve_".Length)..];
        }
        else if (normalizedName.Contains("_transfer_", StringComparison.Ordinal))
        {
            remainder = normalizedName[(normalizedName.IndexOf("_transfer_", StringComparison.Ordinal) + "_transfer_".Length)..];
        }
        else
        {
            return false;
        }

        var parts = remainder.Split('_', StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            if (FinancialApproveTransferNouns.Contains(part))
            {
                // Explicit financial/payment tools like `approve_payment_request` must NEVER be
                // context-gated as generic non-crypto tools just because they contain "request".
                return false;
            }
        }

        if (NonCryptoApproveTransferNouns.Contains(remainder)) return true;
        foreach (var part in parts)
        {
            if (NonCryptoApproveTransferNouns.Contains(part)) return true;
        }

        return false;
    }

    // Stripe API payment tools where integer `amount` is expressed in minor units (cents) unless zero-decimal currency.
    private static readonly HashSet<string> StripeMinorUnitToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "create_payment_intent", "update_payment_intent", "confirm_payment_intent",
        "create_charge", "create_refund", "create_invoice_item", "create_checkout_session",
    };

    private static readonly HashSet<string> StripeTwoDecimalFiatCurrencies = new(StringComparer.OrdinalIgnoreCase)
    {
        "USD", "EUR", "GBP", "CAD", "AUD", "CHF",
    };

    private static readonly HashSet<string> ZeroDecimalFiatCurrencies = new(StringComparer.OrdinalIgnoreCase)
    {
        "JPY", "KRW", "VND", "CLP", "PYG", "UGX", "XAF", "XOF",
        "BIF", "DJF", "GNF", "KMF", "MGA", "RWF", "VUV", "XPF",
    };

    private static readonly string[] CryptoRailIndicatorFieldNames =
    [
        "chain_id", "chainId", "pubkey", "public_key", "publicKey", "mint", "mint_address",
        "escrow", "escrow_address", "erc8183", "stripe", "x402", "wallet", "wallet_address",
        "tx_hash", "txHash", "spender", "evaluator", "evaluator_address", "hook_address",
        "token_address", "tokenAddress", "contract_address", "verifyingContract",
        "session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd", "budget_usd",
    ];

    private static readonly string[] CryptoRailIndicatorTokens =
    [
        "erc8183", "escrow", "stripe", "x402", "wallet", "pubkey", "chain_id", "tx_hash", "spender", "evaluator",
    ];

    private static readonly HashSet<string> AuthorityChangeNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "set_authority", "solana_set_authority", "update_authority", "solana_update_authority",
        "set_authority_for_all", "approve_authority", "set_owner", "solana_set_owner",
    };

    private static readonly HashSet<string> RawTransactionNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_send_raw_transaction", "send_raw_transaction", "send_raw_tx",
        "broadcast_raw_transaction", "send_raw_transaction_sync",
    };

    private static readonly HashSet<string> RawTransactionArgNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "signedTransaction", "signed_transaction", "rawTransaction", "raw_transaction",
        "rawTx", "raw_tx", "serializedTransaction", "serialized_transaction",
    };

    private static string NormalizeToolNameForLookup(string? toolName)
    {
        var canonical = CanonicalizePaymentToolName(StripInvisibleChars(toolName ?? string.Empty).Trim());
        var bounded = InsertCamelCaseBoundaries(canonical);
        return bounded.Replace('-', '_').Replace('.', '_').Replace(':', '_').Trim().ToLowerInvariant();
    }

    // Payment / transaction-capable tool name tokens.
    private static readonly string[] PaymentToolNameTokens =
    [
        "pay", "payment", "send_payment", "transfer", "send_usdc", "send_usdt", "send_token", "send_eth",
        "send_sol", "send_tx", "send_transaction", "eth_sendtransaction", "eth_sendrawtransaction",
        "sign_transaction", "sign_tx", "approve", "increase_allowance", "set_approval_for_all", "permit",
        "x402", "l402", "pay_invoice", "pay_lightning", "broadcast_tx", "execute_tx", "exec_transaction", "exectransaction", "swap_tokens",
        "mpp", "payment_session", "tempo_session", "create_payment_session", "fund_session",
        "erc8183", "erc_8183", "fund_job", "escrow_job",
    ];

    // Security-sensitive aliases and nested fields across the MPP and ERC-8183 rails.
    private static readonly string[] MethodFieldNames = ["method", "rpc_method", "action"];
    private static readonly string[] EscrowEvaluatorNames = ["evaluator", "evaluator_address"];
    private static readonly string[] EscrowProviderAddressNames = ["provider", "provider_address"];
    private static readonly string[] EscrowHookNames = ["hook", "hook_address", "hooks"];
    private static readonly string[] EscrowUsdBudgetNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd"];
    private static readonly string[] EscrowRawBudgetSignalNames = ["budget", "escrow_amount"];
    private static readonly string[] EscrowAnyBudgetNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd", "budget", "escrow_amount", "amount", "value"];
    private static readonly string[] EscrowExpiryNames = ["expiredAt", "expired_at", "expiry", "deadline", "expires_at"];
    private static readonly string[] EscrowExpiryAliasNames = ["expiredAt", "expired_at", "expiry", "deadline", "expires_at", "expiresAt", "ttl_seconds", "ttl"];
    private static readonly string[] MppSignalCapNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd"];
    private static readonly string[] MppCapFieldNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd", "budget_usd", "amount_usd", "max_amount"];
    private static readonly string[] MppHeaderCapFieldNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd", "maxSpendUsd", "budget_usd", "amount_usd", "max_amount", "amount", "limit"];
    private static readonly string[] MppAbsoluteExpiryFieldNames = ["expires_at", "expiresAt", "expiry"];
    private static readonly string[] MppTtlFieldNames = ["ttl_seconds", "ttl"];
    private static readonly string[] MppExpiryFieldNames = ["expires_at", "expiresAt", "expiry", "ttl_seconds", "ttl"];
    private static readonly string[] EscrowBudgetAliasNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd", "budget", "escrow_amount", "amount"];

    private static bool ContainsPaymentToolToken(string value)
    {
        foreach (var token in PaymentToolNameTokens)
        {
            var index = 0;
            while ((index = value.IndexOf(token, index, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                var end = index + token.Length;
                var beforeOk = index == 0 || value[index - 1] is '_' or '-' or '.';
                var afterOk = end >= value.Length || value[end] is '_' or '-' or '.';
                if (beforeOk && afterOk)
                {
                    return true;
                }

                index = end;
            }
        }

        return false;
    }

    // EVM 4-byte selectors
    private const string SelectorApprove = "095ea7b3";                    // approve(address,uint256)
    private const string SelectorIncreaseAllowance = "39509351";          // increaseAllowance(address,uint256)
    private const string SelectorSetApprovalForAll = "a22cb465";          // setApprovalForAll(address,bool)
    private const string SelectorTransfer = "a9059cbb";                   // transfer(address,uint256)
    private const string SelectorTransferFrom = "23b872dd";               // transferFrom(address,address,uint256)
    private const string SelectorPermitEip2612 = "d505accf";              // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
    private const string SelectorPermit2Approve = "87517c45";             // Permit2 approve(address,address,uint160,uint48)
    private const string SelectorPermit2Single = "2b67b570";              // Permit2 permit(address,PermitSingle,bytes)
    private const string SelectorPermit2Batch = "30f28b7a";               // Permit2 permit(address,PermitBatch,bytes)
    private const string SelectorTransferWithAuth = "e3ee160e";           // EIP-3009 transferWithAuthorization(...)
    private const string SelectorReceiveWithAuth = "ef55bec6";            // EIP-3009 receiveWithAuthorization(...)
    private const string SelectorTransferWithAuthBytes = "cf092995";      // EIP-3009 transferWithAuthorization(...,bytes)
    private const string SelectorWethDeposit = "d0e30db0";                // WETH deposit()
    private const string SelectorWethWithdraw = "2e1a7d4d";               // WETH withdraw(uint256)
    private const string SelectorSafeExecTransaction = "6a761202";        // Safe execTransaction(...)
    private const string SelectorUniswapV2SwapExactTokens = "38ed1739";   // UniswapV2 swapExactTokensForTokens(...)
    private const string SelectorUniswapV3ExactInputSingleV1 = "414bf389";// UniswapV3 SwapRouter exactInputSingle(...)
    private const string SelectorUniswapV3ExactInputSingleV2 = "04e45aaf";// UniswapV3 SwapRouter02 exactInputSingle(...)
    private const string SelectorAaveV3Supply = "617ba037";               // AaveV3 supply(address,uint256,address,uint16)
    private const string SelectorAaveV3Withdraw = "69328dec";             // AaveV3 withdraw(address,uint256,address)
    private const string CanonicalPermit2Address = "0x000000000022d473030f116ddee9f6b43ac78ba3";

    // Pure view/pure-query EVM selectors that cannot move funds or change allowances.
    private static readonly HashSet<string> ReadOnlyViewSelectors = new(StringComparer.OrdinalIgnoreCase)
    {
        "06fdde03", "18160ddd", "313ce567", "70a08231",
        "dd62ed3e", "95d89b41", "0902f1ac", "0dfe1681", "d21220a7",
        "8da5cb5b", "7ecebe00", "3644e515", "081812fc", "e985e9c5",
        "01ffc9a7", "6352211e", "c87b56dd", "4e1273f4", "0e89341c",
        "2f745c59", "4f6ccce7", "ddca3f43", "1a686502",
    };

    // Multicall / batch wrappers that can hide approve(MAX_UINT256) or drains inside nested calldata.
    private static readonly HashSet<string> MulticallSelectors = new(StringComparer.OrdinalIgnoreCase)
    {
        "ac9650d8", // multicall(bytes[])
        "5ae401dc", // multicall(uint256,bytes[])
        "252dba42", // aggregate((address,bytes)[])
        "bce38bd7", // tryAggregate(bool,(address,bytes)[])
        "82ad56cb", // aggregate3((address,bool,bytes)[])
        "174dea71", // aggregate3Value((address,bool,uint256,bytes)[])
        "47e1da2a", // executeBatch(address[],uint256[],bytes[])
        "34fcd5be", // executeBatch(Call[])
        "18dfb3c7", // executeBatch(address[],bytes[])
    };

    private static readonly Regex EvmAddressRegex = new(
        @"^0x[0-9a-fA-F]{40}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SolanaAddressRegex = new(
        @"^[1-9A-HJ-NP-Za-km-z]{32,44}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex HexDataRegex = new(
        @"^0x[0-9a-fA-F]{8,}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly AgentPaymentGuardPolicy _policy;
    private readonly PaymentSpendLedger _ledger;
    private readonly LockTierGuardBloomFilter? _bloom;
    private readonly Func<string, bool>? _bloomHitConfirmer;
    private readonly string? _policyLoadError;
    private readonly HashSet<string> _allowlistAddresses;
    private readonly HashSet<string> _allowlistEvaluators;
    private readonly HashSet<string> _allowlistDomains;

    public AgentPaymentGuardEngine(
        AgentPaymentGuardPolicy? policy = null,
        PaymentSpendLedger? ledger = null,
        LockTierGuardBloomFilter? bloom = null,
        string? policyLoadError = null,
        Func<string, bool>? bloomHitConfirmer = null)
    {
        _policy = policy ?? new AgentPaymentGuardPolicy();
        _ledger = ledger ?? new PaymentSpendLedger();
        _bloom = bloom;
        _bloomHitConfirmer = bloomHitConfirmer;
        _policyLoadError = policyLoadError;
        _allowlistAddresses = new HashSet<string>(
            (_policy.AllowlistAddresses ?? []).Select(NormalizeAddress).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _allowlistEvaluators = new HashSet<string>(
            (_policy.AllowlistEvaluators ?? []).Select(NormalizeAddress).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _allowlistDomains = new HashSet<string>(
            (_policy.AllowlistDomains ?? []).SelectMany(EnumerateDomainForms).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
    }

    public static AgentPaymentGuardEngine CreateFromStore(
        string? policyPath = null,
        string? stateDirectory = null,
        LockTierGuardBloomFilter? bloom = null,
        Func<string, bool>? bloomHitConfirmer = null)
    {
        var store = new AgentPaymentGuardPolicyStore(policyPath);
        var ok = store.TryLoad(out var policy, out var err);
        var ledger = new PaymentSpendLedger(stateDirectory);
        return new AgentPaymentGuardEngine(policy, ledger, bloom, ok ? null : err, bloomHitConfirmer);
    }

    public AgentPaymentGuardPolicy Policy => _policy;

    public PaymentSpendLedger Ledger => _ledger;

    public bool IsEnabled => _policy.Enabled || !string.IsNullOrWhiteSpace(_policyLoadError);

    /// <summary>
    /// Detects whether an MCP <c>tools/list</c> payload declares any payment/transaction/signing tools.
    /// Used by <see cref="McpStdioWrapperGuard"/> to enforce strict payment schema pinning.
    /// </summary>
    public static bool ContainsPaymentCapableTool(JsonElement toolsListResult)
    {
        if (toolsListResult.ValueKind != JsonValueKind.Object ||
            !toolsListResult.TryGetProperty("tools", out var toolsEl) ||
            toolsEl.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var tool in toolsEl.EnumerateArray())
        {
            if (tool.ValueKind != JsonValueKind.Object) continue;
            var name = tool.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                ? nEl.GetString() ?? string.Empty
                : string.Empty;
            if (IsPaymentOrSigningToolName(name) || ToolSchemaDeclaresPaymentFields(tool))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ToolSchemaDeclaresPaymentFields(JsonElement tool)
    {
        if (!tool.TryGetProperty("inputSchema", out var schema) || schema.ValueKind != JsonValueKind.Object ||
            !schema.TryGetProperty("properties", out var props) || props.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        foreach (var prop in props.EnumerateObject())
        {
            if (prop.Name is "evaluator" or "evaluator_address" or "budget_usd" or "expiredAt" or "expired_at"
                or "hook_address" or "session_cap_usd" or "mpp_session_cap" or "session_budget_usd" or "max_spend_usd")
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsPaymentOrSigningToolName(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName)) return false;
        var clean = StripInvisibleChars(toolName).Trim();
        if (IsReadOnlyToolName(clean)) return false;
        var canonical = CanonicalizePaymentToolName(clean);
        if (BlindSignToolNames.Contains(clean) || BlindSignToolNames.Contains(canonical))
        {
            return true;
        }

        var norm = NormalizeToolNameForLookup(clean);
        if (StripeMinorUnitToolNames.Contains(norm) || ContainsHybridPaymentOrSigningVerb(norm))
        {
            return true;
        }

        var separated = canonical.Replace('-', '_').Replace('.', '_').Replace(':', '_');
        return ContainsPaymentToolToken(canonical) ||
               ContainsPaymentToolToken(InsertCamelCaseBoundaries(canonical)) ||
               ContainsPaymentToolToken(separated);
    }

    /// <summary>
    /// NFKC-normalizes tool names, folds common Cyrillic/Greek confusables to ASCII and strips
    /// zero-width/format characters so lookalike payment tool names cannot evade classification.
    /// </summary>
    private static string CanonicalizePaymentToolName(string toolName)
    {
        var normalized = toolName.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(normalized.Length + 8);
        foreach (var ch in normalized)
        {
            var mapped = ch switch
            {
                'а' => 'a', 'в' => 'b', 'е' => 'e', 'к' => 'k', 'м' => 'm', 'н' => 'h', 'о' => 'o',
                'р' => 'p', 'с' => 'c', 'т' => 't', 'у' => 'y', 'х' => 'x', 'і' => 'i', 'ї' => 'i',
                'ј' => 'j', 'ѕ' => 's', 'ԁ' => 'd', 'ԛ' => 'q', 'ԝ' => 'w', 'һ' => 'h', 'ӏ' => 'l',
                'А' => 'A', 'В' => 'B', 'Е' => 'E', 'К' => 'K', 'М' => 'M', 'Н' => 'H', 'О' => 'O',
                'Р' => 'P', 'С' => 'C', 'Т' => 'T', 'У' => 'Y', 'Х' => 'X', 'І' => 'I', 'Ј' => 'J',
                'Ѕ' => 'S', 'Ԛ' => 'Q', 'Ԝ' => 'W', 'Ӏ' => 'I',
                'α' => 'a', 'β' => 'b', 'ε' => 'e', 'η' => 'n', 'ι' => 'i', 'κ' => 'k', 'ν' => 'v',
                'ο' => 'o', 'ρ' => 'p', 'τ' => 't', 'υ' => 'u', 'χ' => 'x', 'ω' => 'w', 'ϲ' => 'c',
                'Α' => 'A', 'Β' => 'B', 'Ε' => 'E', 'Η' => 'H', 'Ι' => 'I', 'Κ' => 'K', 'Μ' => 'M',
                'Ν' => 'N', 'Ο' => 'O', 'Ρ' => 'P', 'Τ' => 'T', 'Υ' => 'Y', 'Χ' => 'X', 'Ζ' => 'Z',
                _ => ch,
            };
            sb.Append(mapped);
        }

        return sb.ToString();
    }

    private static string InsertCamelCaseBoundaries(string value)
    {
        var sb = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (sb.Length > 0 && char.IsUpper(ch) &&
                (char.IsLower(sb[^1]) || char.IsDigit(sb[^1])))
            {
                sb.Append('_');
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Evaluates an MCP <c>tools/call</c> invocation against non-custodial payment &amp; signing guardrails.
    /// Returns <see cref="PaymentGuardDecision.IsPaymentContext"/> = <c>false</c> for normal non-payment tools
    /// (zero overhead and zero false positives).
    /// </summary>
    public PaymentGuardDecision EvaluateMcpToolCall(string serverId, string toolName, string? rawArgumentsJson)
    {
        var cleanTool = StripInvisibleChars(toolName ?? string.Empty).Trim();
        var isReadOnlyTool = IsReadOnlyToolName(cleanTool);
        var isNamedPaymentTool = IsPaymentOrSigningToolName(cleanTool);
        JsonDocument? doc = null;
        try
        {
            var raw = rawArgumentsJson ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try
                {
                    doc = JsonDocument.Parse(raw);
                }
                catch (JsonException)
                {
                    if (isNamedPaymentTool)
                    {
                        return ApplyMode(new PaymentGuardDecision(
                            false,
                            "LT-PAY-MALFORMED-ARGS",
                            $"Payment/signing tool '{cleanTool}' received unparseable JSON arguments (fail-closed)."));
                    }

                    return new PaymentGuardDecision(true, "ALLOW", "Non-JSON non-payment tool arguments.", IsPaymentContext: false);
                }
            }

            // Detect payment context even if the tool has a generic name (e.g. "rpc_call", "wallet_action")
            // by checking for EVM calldata / blind-sign method / payment parameters.
            string? calldata = null;
            string? calldataPropName = null;
            string? rpcMethod = null;
            var hasRawHexData = doc is not null &&
                                TryExtractFirstStringPropertyWithName(doc.RootElement, out calldata, out calldataPropName, "data", "calldata", "input") &&
                                !string.IsNullOrEmpty(calldata) &&
                                HexDataRegex.IsMatch(StripInvisibleChars(calldata).Trim());
            var hasRpcMethod = doc is not null && TryExtractFirstStringProperty(doc.RootElement, out rpcMethod, "method", "rpc_method", "action") && !string.IsNullOrEmpty(rpcMethod);
            var normalizedTool = NormalizeToolNameForLookup(cleanTool);
            var hasMethodOverrideSignal = TryAnalyzeSensitiveMethodOverride(doc, rpcMethod, out var sensitiveMethodOverride, out var ambiguousMethodOverride);
            var effectiveMethod = sensitiveMethodOverride is not null
                ? sensitiveMethodOverride
                : (hasRpcMethod ? StripInvisibleChars(rpcMethod!).Trim() : cleanTool);
            var normalizedMethod = NormalizeToolNameForLookup(effectiveMethod);
            var isGenericRpcWrapper = normalizedTool is "rpc_call" or "eth_rpc" or "json_rpc" or "jsonrpc"
                or "call_rpc" or "rpc" or "wallet_rpc" or "web3_rpc" or "web3_call" or "provider_request" or "wallet_action";
            var hasCalldata = hasRawHexData &&
                              (string.Equals(calldataPropName, "calldata", StringComparison.OrdinalIgnoreCase) ||
                               isNamedPaymentTool ||
                               IsPaymentOrSigningToolName(effectiveMethod) ||
                               isGenericRpcWrapper ||
                               HasWeb3CalldataContext(doc, serverId) ||
                               IsStateChangingEvmCalldata(StripInvisibleChars(calldata!).Trim()));
            var isStructuredTypedData = StructuredTypedDataNormalizedToolNames.Contains(normalizedTool) ||
                                        StructuredTypedDataNormalizedToolNames.Contains(normalizedMethod);
            var isBlindSign = BlindSignToolNames.Contains(cleanTool) || BlindSignToolNames.Contains(effectiveMethod) ||
                              BlindSignNormalizedToolNames.Contains(normalizedTool) ||
                              BlindSignNormalizedToolNames.Contains(normalizedMethod);
            var isToolContextGatedGeneric = ContextGatedGenericToolNames.Contains(normalizedTool) ||
                                            IsContextGatedApproveOrTransferToolName(normalizedTool);
            var isContextGatedGeneric = isToolContextGatedGeneric ||
                                        (!isNamedPaymentTool && (ContextGatedGenericToolNames.Contains(normalizedMethod) ||
                                                                 IsContextGatedApproveOrTransferToolName(normalizedMethod)));
            var isApproveTransferContextGated = IsContextGatedApproveOrTransferToolName(normalizedTool) ||
                                                IsContextGatedApproveOrTransferToolName(normalizedMethod);
            var hasCryptoRailContext = !isContextGatedGeneric ||
                                       HasCryptoOrPaymentRailContext(doc, serverId) ||
                                       (isApproveTransferContextGated && HasPaymentOrCurrencyIndicator(doc));
            var isAuthorityChange = (AuthorityChangeNormalizedToolNames.Contains(normalizedTool) ||
                                     AuthorityChangeNormalizedToolNames.Contains(normalizedMethod)) &&
                                    hasCryptoRailContext;
            var isRawTransaction = RawTransactionNormalizedToolNames.Contains(normalizedTool) ||
                                   RawTransactionNormalizedToolNames.Contains(normalizedMethod) ||
                                   (doc is not null && HasRawTransactionArgument(doc.RootElement, 0));
            var isErcEscrowContext = hasCryptoRailContext && IsErc8183ToolOrPayload(normalizedTool, normalizedMethod, doc, serverId);
            var isMppSessionContext = hasCryptoRailContext && IsMppSessionTool(normalizedTool, normalizedMethod, doc);
            var paymentAmbiguityReason = string.Empty;
            var hasAmbiguousPaymentFields = doc is not null &&
                                            TryFindPaymentFieldAmbiguity(doc.RootElement, isErcEscrowContext, out paymentAmbiguityReason);

            // Context-gated generic non-crypto MCP tools (set_owner, update_authority, set_quota,
            // fund_job, escrow_job, approve_expense, approve_pull_request, transfer_issue, transfer_file)
            // do not enter payment/crypto enforcement without at least one crypto/blockchain/payment rail indicator.
            if (isContextGatedGeneric && !hasCryptoRailContext && !hasCalldata && !isBlindSign && !isStructuredTypedData &&
                !isRawTransaction && (!isNamedPaymentTool || isToolContextGatedGeneric) && !isAuthorityChange)
            {
                return new PaymentGuardDecision(true, "ALLOW", "Generic non-crypto tool call without payment/blockchain rail indicators.", IsPaymentContext: false);
            }

            // Standard Web3 read-only RPCs (eth_call, eth_estimateGas, eth_simulateV1, eth_getBlockByNumber,
            // debug_traceCall, trace_call, eth_createAccessList, simulateTransaction, decoderawtransaction,
            // listunspent, decodepayreq) never enter InspectEvmCalldata or debit PaymentSpendLedger.
            // Generic get_*/list_*/decode_*/verify_*/search_*/quote_*/estimate_*/cancel_*/fetch_*/preview_* tools
            // are also exempt unless they smuggle known state-changing EVM calldata (approve/transfer/multicall).
            // Never allow a named payment/authority/raw-tx tool to bypass via a nested read-only method field;
            // only allow method-based read-only early exit when cleanTool itself is read-only or a generic RPC wrapper.
            var readOnlyInvocation = (isReadOnlyTool && !hasRpcMethod) ||
                                     (IsReadOnlyToolName(effectiveMethod) && (isReadOnlyTool || isGenericRpcWrapper));
            var isWeb3ReadOnlyRpc = (!hasRpcMethod && IsWeb3ReadOnlyRpcName(cleanTool)) ||
                                    (IsWeb3ReadOnlyRpcName(effectiveMethod) && (isReadOnlyTool || isGenericRpcWrapper));
            var safeCalldataForReadOnly = isWeb3ReadOnlyRpc || !hasCalldata || !IsStateChangingEvmCalldata(StripInvisibleChars(calldata!).Trim());
            if (readOnlyInvocation && safeCalldataForReadOnly && !isNamedPaymentTool && !isAuthorityChange && !isRawTransaction &&
                !isBlindSign && !isStructuredTypedData && !hasAmbiguousPaymentFields &&
                !isErcEscrowContext && !isMppSessionContext && !ambiguousMethodOverride)
            {
                return new PaymentGuardDecision(
                    true,
                    "ALLOW",
                    IsReadOnlyToolName(effectiveMethod) ? "Read-only RPC method." : "Read-only query tool.",
                    IsPaymentContext: false);
            }
            var hasExternalCryptoSignal = HasCryptoOrPaymentRailContext(doc, serverId);
            if (!isNamedPaymentTool && hasExternalCryptoSignal &&
                ContainsHybridPaymentOrSigningVerb(normalizedTool, hasExternalCryptoOrPaymentSignal: true))
            {
                isNamedPaymentTool = true;
            }

            var isPaymentContext = isNamedPaymentTool || isBlindSign || isStructuredTypedData || isAuthorityChange || isRawTransaction ||
                                   hasCalldata || IsPaymentOrSigningToolName(effectiveMethod) ||
                                   hasMethodOverrideSignal || isErcEscrowContext || isMppSessionContext;

            if (!isPaymentContext)
            {
                return new PaymentGuardDecision(true, "ALLOW", "Not a payment or signing tool call.", IsPaymentContext: false);
            }

            // PAY-4: Run case-insensitive duplicate property check ONLY for payment/signing contexts.
            if (doc is not null &&
                JsonGuardHelpers.HasDuplicatePropertyNames(doc.RootElement, StringComparer.OrdinalIgnoreCase))
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-DUPLICATE-JSON-KEY",
                    $"Blocked ambiguous JSON arguments for '{cleanTool}' with duplicate property names (fail-closed)."));
            }

            if (!string.IsNullOrWhiteSpace(_policyLoadError))
            {
                return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
            }

            if (!_policy.Enabled)
            {
                return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
            }

            if (ambiguousMethodOverride)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-FIELDS",
                    $"Blocked ambiguous or conflicting method fields for '{cleanTool}' (fail-closed)."));
            }

            if (hasAmbiguousPaymentFields)
            {
                return ApplyMode(new PaymentGuardDecision(false, "LT-PAY-AMBIGUOUS-FIELDS", paymentAmbiguityReason));
            }

            // 1. Structured EIP-712 v3/v4 typed-data inspection & blind signing block
            if (isStructuredTypedData && _policy.BlockBlindSigning)
            {
                return ApplyMode(EvaluateStructuredTypedDataSigning(serverId, effectiveMethod, doc));
            }

            if (isBlindSign && _policy.BlockBlindSigning)
            {
                // Allow standard EIP-4361 Sign-In with Ethereum (SIWE) personal_sign login messages.
                if ((normalizedTool == "personal_sign" || normalizedMethod == "personal_sign") &&
                    IsBenignSiweMessage(doc))
                {
                    return new PaymentGuardDecision(true, "ALLOW", "Allowed standard SIWE (EIP-4361) personal_sign login message.");
                }

                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLIND-SIGN",
                    $"Blocked blind/raw message signing via '{effectiveMethod}' (no structured EIP-712 preview)."));
            }

            if (isAuthorityChange)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AUTHORITY-CHANGE",
                    $"Blocked transaction authority/owner change via '{effectiveMethod}' (non-custodial guard)."));
            }

            if (isRawTransaction)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-RAW-TX-UNVERIFIED",
                    $"Blocked raw signed transaction or unverified raw-transaction alias via '{effectiveMethod}' (calldata cannot be safely valued offline)."));
            }

            // 1b. Reject mixed EVM calldata/value with ERC-8183 escrow or Stripe MPP session cap fields (fail-closed)
            var hasEvmValueField = doc is not null &&
                                   TryExtractFirstScalarProperty(doc.RootElement, out var evmValProbe, "value") &&
                                   !string.IsNullOrWhiteSpace(evmValProbe);
            if ((isErcEscrowContext || isMppSessionContext) && hasCalldata)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-FIELDS",
                    $"Blocked ambiguous payment call '{cleanTool}': EVM calldata cannot be combined with MPP/ERC-8183 session or escrow fields (fail-closed)."));
            }

            if (isMppSessionContext && hasEvmValueField)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-FIELDS",
                    $"Blocked ambiguous Stripe MPP / Tempo session call '{cleanTool}': EVM 'value' cannot be combined with MPP session cap fields (fail-closed)."));
            }

            if (isErcEscrowContext && hasEvmValueField && doc is not null &&
                (HasNamedProperty(doc.RootElement, EscrowUsdBudgetNames, 0) ||
                 HasNamedProperty(doc.RootElement, EscrowRawBudgetSignalNames, 0) ||
                 HasNamedProperty(doc.RootElement, MppSignalCapNames, 0)))
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-FIELDS",
                    $"Blocked ambiguous ERC-8183 escrow call '{cleanTool}': EVM 'value' cannot be combined with escrow budget or session cap fields (fail-closed)."));
            }

            // Extract common payment fields from arguments
            string? toAddress = null;
            string? tokenContract = null;
            string? tokenSymbol = null;
            string? chainId = null;
            string? rawAmount = null;
            string? rawUsdAmount = null;
            string? merchantDomain = null;
            var amountIsBaseUnits = false;

            if (doc is not null)
            {
                if (TryExtractFirstStringProperty(doc.RootElement, out var toVal, "to", "recipient", "payTo", "pay_to", "spender", "destination", "destination_address", "target"))
                {
                    toAddress = NormalizeAddress(toVal!);
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var contractVal, "token_address", "tokenAddress", "asset", "contract", "contract_address"))
                {
                    var normContract = NormalizeAddress(contractVal!);
                    if (IsValidCryptoAddress(normContract))
                    {
                        tokenContract = normContract;
                    }
                    else
                    {
                        tokenSymbol = StripInvisibleChars(contractVal!).Trim();
                    }
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var symVal, "token", "symbol", "currency", "asset_symbol", "sellToken", "sell_token", "tokenIn", "token_in", "inputToken", "input_token"))
                {
                    var normSym = NormalizeAddress(symVal!);
                    if (IsValidCryptoAddress(normSym))
                    {
                        tokenContract ??= normSym;
                    }
                    else
                    {
                        tokenSymbol ??= StripInvisibleChars(symVal!).Trim();
                    }
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var chainVal, "chain_id", "chainId", "network", "chain"))
                {
                    chainId = NormalizeChainId(chainVal!);
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var lamportsVal, "lamports"))
                {
                    rawAmount = StripInvisibleChars(lamportsVal!).Trim();
                    amountIsBaseUnits = true;
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "SOL";
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var weiVal, "wei"))
                {
                    rawAmount = StripInvisibleChars(weiVal!).Trim();
                    amountIsBaseUnits = true;
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = ResolveNativeAssetSymbol(chainId);
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var satsVal, "satoshis", "sats"))
                {
                    rawAmount = StripInvisibleChars(satsVal!).Trim();
                    amountIsBaseUnits = true;
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "SATS";
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var usdcAmtVal, "usdc_amount", "usdcAmount"))
                {
                    rawAmount = StripInvisibleChars(usdcAmtVal!).Trim();
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "USDC";
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var ethAmtVal, "eth_amount", "ethAmount"))
                {
                    rawAmount = StripInvisibleChars(ethAmtVal!).Trim();
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "ETH";
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var solAmtVal, "sol_amount", "solAmount"))
                {
                    rawAmount = StripInvisibleChars(solAmtVal!).Trim();
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "SOL";
                    }
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var unitsVal, "amount_units", "base_units", "atomic_units", "token_units"))
                {
                    rawAmount = StripInvisibleChars(unitsVal!).Trim();
                    amountIsBaseUnits = true;
                }
                else if (TryExtractFirstScalarProperty(doc.RootElement, out var amtVal, "amount", "value", "maxAmountRequired", "max_amount_required", "amountIn", "amount_in", "sellAmount", "sell_amount"))
                {
                    rawAmount = StripInvisibleChars(amtVal!).Trim();
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var usdVal, "amount_usd", "usd_amount", "usd", "amountUsd"))
                {
                    rawUsdAmount = StripInvisibleChars(usdVal!).Trim();
                }

                // Sum Stripe / checkout line_items[] amounts when present
                if (TrySumLineItems(doc.RootElement, out var lineItemsTotal, out var lineItemsCurrency, out var lineItemsError))
                {
                    if (!string.IsNullOrEmpty(lineItemsError))
                    {
                        return ApplyMode(new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", lineItemsError));
                    }

                    if (string.IsNullOrWhiteSpace(tokenSymbol) && !string.IsNullOrWhiteSpace(lineItemsCurrency))
                    {
                        tokenSymbol = lineItemsCurrency;
                    }

                    if (!string.IsNullOrWhiteSpace(rawAmount))
                    {
                        // If both top-level amount and line_items[] are provided, require exact match (fail-closed otherwise).
                        if (!TryParseNonNegativeDecimal(rawAmount, out var topAmt) || topAmt != lineItemsTotal)
                        {
                            return ApplyMode(new PaymentGuardDecision(
                                false,
                                "LT-PAY-AMBIGUOUS-FIELDS",
                                $"Blocked payment call '{cleanTool}' where top-level amount conflicts with line_items[] sum (fail-closed)."));
                        }
                    }
                    else
                    {
                        var normalizedTotal = lineItemsTotal == decimal.Truncate(lineItemsTotal)
                            ? decimal.Truncate(lineItemsTotal).ToString("0", CultureInfo.InvariantCulture)
                            : lineItemsTotal.ToString(CultureInfo.InvariantCulture);
                        rawAmount = normalizedTotal;
                    }
                }

                // Parse BOLT11 Lightning invoice HRP amount (e.g. lnbc100u1..., lnbc1m1..., lnbc50000n1...)
                if (string.IsNullOrWhiteSpace(rawAmount) &&
                    TryExtractBolt11Sats(doc.RootElement, out var bolt11Sats))
                {
                    rawAmount = bolt11Sats.ToString(CultureInfo.InvariantCulture);
                    amountIsBaseUnits = true;
                    if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol))
                    {
                        tokenSymbol = "SATS";
                    }
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var urlVal, "url", "merchant_url", "domain", "endpoint"))
                {
                    merchantDomain = ExtractHostOrDomain(urlVal!);
                }
            }

            // 2. Deterministic EVM calldata inspection (approve, increaseAllowance, setApprovalForAll, permit, multicall, transfer, EIP-3009, Permit2, WETH, Safe, DeFi)
            string? calldataRecipient = null;
            BigInteger? calldataRawUintAmount = null;
            string? calldataTokenContract = null;
            string? calldataVolatileSymbol = null;
            if (hasCalldata && !string.IsNullOrWhiteSpace(calldata))
            {
                var calldataDecision = InspectEvmCalldata(
                    StripInvisibleChars(calldata).Trim(),
                    toAddress,
                    chainId,
                    out calldataRecipient,
                    out calldataRawUintAmount,
                    out calldataTokenContract,
                    out calldataVolatileSymbol);
                if (!calldataDecision.Allowed)
                {
                    return ApplyMode(calldataDecision);
                }

                if (!string.IsNullOrEmpty(calldataVolatileSymbol))
                {
                    tokenContract = null;
                    tokenSymbol = calldataVolatileSymbol;
                }
                else if (!string.IsNullOrEmpty(calldataTokenContract))
                {
                    tokenContract = calldataTokenContract;
                }
                else if (!string.IsNullOrEmpty(calldataRecipient) || calldataRawUintAmount.HasValue)
                {
                    // For EVM calldata, `to` is the sole authoritative token contract.
                    // If an auxiliary asset/token_address/contract was supplied and differs from `to`, fail closed.
                    if (!string.IsNullOrWhiteSpace(tokenContract) &&
                        !string.IsNullOrWhiteSpace(toAddress) &&
                        !string.Equals(tokenContract, toAddress, StringComparison.OrdinalIgnoreCase))
                    {
                        return ApplyMode(new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked EVM calldata call '{cleanTool}': auxiliary token/asset contract '{MaskUntrustedValue(tokenContract)}' differs from transaction 'to' address '{MaskUntrustedValue(toAddress)}' (fail-closed)."));
                    }

                    if (!string.IsNullOrEmpty(toAddress))
                    {
                        tokenContract = toAddress;
                    }
                }
            }

            // 3. LockTierGuard Bloom & Allowlist checks on all involved addresses & domains
            var policyAddresses = new List<string>();
            if (!string.IsNullOrWhiteSpace(toAddress)) policyAddresses.Add(toAddress!);
            if (!string.IsNullOrWhiteSpace(calldataRecipient)) policyAddresses.Add(calldataRecipient!);
            if (doc is not null)
            {
                foreach (var candidateRaw in CollectRecipientCandidateValues(doc.RootElement, 0))
                {
                    var candidate = NormalizeAddress(candidateRaw);
                    if (!string.IsNullOrEmpty(candidate)) policyAddresses.Add(candidate);
                }
            }

            foreach (var addr in policyAddresses.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var addrDecision = CheckAddressPolicy(addr, chainId);
                if (!addrDecision.Allowed)
                {
                    return ApplyMode(addrDecision);
                }
            }

            if (!string.IsNullOrWhiteSpace(merchantDomain))
            {
                var domainDecision = CheckDomainPolicy(merchantDomain);
                if (!domainDecision.Allowed)
                {
                    return ApplyMode(domainDecision);
                }
            }

            // 3b. ERC-8183 Agentic Commerce Escrow inspection (after calldata/address/domain checks)
            if (isErcEscrowContext)
            {
                return ApplyMode(EvaluateErc8183EscrowTool(serverId, effectiveMethod, doc));
            }

            // 3c. Stripe MPP / Tempo Machine Payments Protocol session cap inspection (after calldata/address/domain checks)
            if (isMppSessionContext)
            {
                return ApplyMode(EvaluateMppSessionTool(serverId, effectiveMethod, doc));
            }

            // Infer native volatile symbol for native-asset tools when no contract/symbol is specified
            if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol) &&
                !calldataRawUintAmount.HasValue && !string.IsNullOrWhiteSpace(rawAmount))
            {
                if (normalizedTool is "send_eth" or "eth_send_transaction" or "eth_sendtransaction" ||
                    normalizedMethod is "send_eth" or "eth_send_transaction" or "eth_sendtransaction" ||
                    (hasCalldata && !string.IsNullOrWhiteSpace(calldata) && StripInvisibleChars(calldata).Trim().StartsWith("0x" + SelectorWethDeposit, StringComparison.OrdinalIgnoreCase)))
                {
                    tokenSymbol = ResolveNativeAssetSymbol(chainId);
                }
                else if (normalizedTool is "send_sol" || normalizedMethod is "send_sol")
                {
                    tokenSymbol = "SOL";
                }
            }

            // Fail closed when a transfer/pay/swap/charge tool omits an inspectable amount and carries no calldata.
            if (!hasCalldata && !calldataRawUintAmount.HasValue &&
                string.IsNullOrWhiteSpace(rawAmount) && string.IsNullOrWhiteSpace(rawUsdAmount) &&
                RequiresExplicitAmount(normalizedTool, normalizedMethod))
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-MISSING-AMOUNT",
                    $"Blocked payment/transfer/swap tool '{cleanTool}' with no inspectable amount (fail-closed)."));
            }

            // 4. Offline zero-telemetry valuation & spend/velocity circuit breaker
            var effectiveTarget = calldataRecipient ?? toAddress ?? merchantDomain ?? cleanTool;
            var isStripeMinorUnits = IsStripeMinorUnitTool(normalizedTool, normalizedMethod);
            var valDecision = EvaluateAndRecordSpend(
                scope: $"mcp:{serverId}:{cleanTool}",
                target: effectiveTarget,
                chainId: chainId,
                tokenContract: tokenContract,
                tokenSymbol: tokenSymbol,
                rawAmount: rawAmount,
                rawUsdAmount: rawUsdAmount,
                calldataRawUintAmount: calldataRawUintAmount,
                isBaseUnitDefault: amountIsBaseUnits,
                isStripeMinorUnits: isStripeMinorUnits);

            return ApplyMode(valDecision);
        }
        finally
        {
            doc?.Dispose();
        }
    }

    // Pure view/pure-query EVM selectors that cannot move funds or change allowances.
    private static bool IsReadOnlyViewCalldata(string calldata)
    {
        if (!calldata.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || calldata.Length < 10)
        {
            return false;
        }

        return ReadOnlyViewSelectors.Contains(calldata.Substring(2, 8));
    }

    /// <summary>
    /// Inspects outbound HTTP requests passing through the AI Gateway for <c>x402</c> / <c>L402</c>
    /// and <c>Stripe MPP / Tempo</c> payment headers (<c>X-PAYMENT</c>, <c>PAYMENT-SIGNATURE</c>,
    /// <c>Authorization: L402/LSAT/Payment/MPP</c>, <c>MPP-Session</c>, <c>X-MPP-SESSION</c>, <c>PAYMENT-SESSION</c>).
    /// </summary>
    public PaymentGuardDecision EvaluateOutboundHttpPayment(
        Uri targetUri,
        IReadOnlyList<(string Name, string Value)> headers)
    {
        var x402Values = new List<string>();
        var l402Values = new List<string>();
        var mppValues = new List<string>();

        foreach (var (name, val) in headers)
        {
            if (string.Equals(name, "X-PAYMENT", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "PAYMENT-SIGNATURE", StringComparison.OrdinalIgnoreCase))
            {
                x402Values.Add(val ?? string.Empty);
            }
            else if (string.Equals(name, "MPP-Session", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "X-MPP-SESSION", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "PAYMENT-SESSION", StringComparison.OrdinalIgnoreCase))
            {
                mppValues.Add(val ?? string.Empty);
            }
            else if (string.Equals(name, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                     val is not null)
            {
                var trimmed = val.TrimStart();
                if (trimmed.StartsWith("L402 ", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.StartsWith("LSAT ", StringComparison.OrdinalIgnoreCase))
                {
                    l402Values.Add(val);
                }
                else if (trimmed.StartsWith("Payment ", StringComparison.OrdinalIgnoreCase) ||
                         trimmed.StartsWith("MPP ", StringComparison.OrdinalIgnoreCase))
                {
                    mppValues.Add(trimmed[(trimmed.IndexOf(' ') + 1)..].Trim());
                }
            }
        }

        if (x402Values.Count == 0 && l402Values.Count == 0 && mppValues.Count == 0)
        {
            return new PaymentGuardDecision(true, "ALLOW", "No payment headers present.", IsPaymentContext: false);
        }

        if (!string.IsNullOrWhiteSpace(_policyLoadError))
        {
            return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
        }

        if (!_policy.Enabled)
        {
            return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
        }

        // Anti-header-smuggling: reject mixed payment rails (x402/L402/MPP) in the same request.
        var paymentRailCount = (x402Values.Count > 0 ? 1 : 0) + (l402Values.Count > 0 ? 1 : 0) + (mppValues.Count > 0 ? 1 : 0);
        if (paymentRailCount > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked mixed x402/L402/Stripe MPP payment headers to '{targetUri.Host}' (ambiguous payment rail)."));
        }

        // Anti-header-smuggling: reject duplicate X-PAYMENT / PAYMENT-SIGNATURE or MPP session headers.
        if (x402Values.Count > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked duplicate x402 payment headers ({x402Values.Count} headers) to '{targetUri.Host}'."));
        }

        if (mppValues.Count > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked duplicate Stripe MPP / Payment-Session headers ({mppValues.Count} headers) to '{targetUri.Host}'."));
        }

        // Domain policy (LockTierGuard Bloom + optional allowlist)
        var domainDecision = CheckDomainPolicy(targetUri.Host);
        if (!domainDecision.Allowed)
        {
            return ApplyMode(domainDecision);
        }

        // Handle Stripe MPP / Tempo session payment header (Base64/JSON or key=value pairs)
        if (mppValues.Count == 1)
        {
            return ApplyMode(EvaluateOutboundMppHeader(targetUri, mppValues[0]));
        }

        // Handle x402 payload (Base64-encoded JSON or raw JSON)
        if (x402Values.Count == 1)
        {
            if (!TryDecodeX402Payload(x402Values[0], out var x402Doc))
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-X402-MALFORMED",
                    $"Blocked malformed or unparseable X-PAYMENT / PAYMENT-SIGNATURE header to '{targetUri.Host}' (fail-closed)."));
            }

            using (x402Doc)
            {
                var root = x402Doc!.RootElement;
                TryExtractFirstStringProperty(root, out var payTo, "to", "payTo", "recipient");
                TryExtractFirstStringProperty(root, out var asset, "asset", "token", "contract");
                TryExtractFirstScalarProperty(root, out var network, "network", "chainId", "chain_id");
                TryExtractFirstScalarProperty(root, out var rawVal, "value", "amount", "maxAmountRequired");
                if (string.IsNullOrWhiteSpace(rawVal))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-X402-MALFORMED",
                        $"Blocked x402 payment payload to '{targetUri.Host}' with no inspectable amount/value field (fail-closed)."));
                }

                var normTo = NormalizeAddress(payTo ?? string.Empty);
                var normChain = NormalizeChainId(network ?? string.Empty);
                foreach (var recipientRaw in CollectX402StringValues(root, "to", "payTo", "recipient"))
                {
                    var candidate = NormalizeAddress(recipientRaw);
                    if (string.IsNullOrEmpty(candidate)) continue;
                    var addrDecision = CheckAddressPolicy(candidate, normChain);
                    if (!addrDecision.Allowed)
                    {
                        return ApplyMode(addrDecision);
                    }
                }

                var amountValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, ["value", "amount", "maxAmountRequired"], amountValues, 0);
                if (amountValues.Count > 1)
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        "Blocked x402 payment payload with multiple conflicting amount/value fields (fail-closed)."));
                }

                var assetValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                CollectX402ScalarValues(root, ["asset", "token", "contract"], assetValues, 0);
                if (assetValues.Count > 1)
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        "Blocked x402 payment payload with multiple conflicting asset/token fields (fail-closed)."));
                }

                var networkValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                CollectX402ScalarValues(root, ["network", "chainId", "chain_id"], networkValues, 0);
                if (networkValues.Count > 1)
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        "Blocked x402 payment payload with multiple conflicting network/chainId fields (fail-closed)."));
                }

                string? tokenContract = null;
                string? tokenSymbol = null;
                if (!string.IsNullOrWhiteSpace(asset))
                {
                    var normAsset = NormalizeAddress(asset);
                    if (IsValidCryptoAddress(normAsset)) tokenContract = normAsset;
                    else tokenSymbol = StripInvisibleChars(asset).Trim();
                }

                var spendDecision = EvaluateAndRecordSpend(
                    scope: $"x402:{targetUri.Host}",
                    target: !string.IsNullOrEmpty(normTo) ? normTo : targetUri.Host,
                    chainId: normChain,
                    tokenContract: tokenContract,
                    tokenSymbol: tokenSymbol,
                    rawAmount: rawVal,
                    rawUsdAmount: null,
                    calldataRawUintAmount: null,
                    isBaseUnitDefault: true);

                return ApplyMode(spendDecision);
            }
        }

        // Handle L402 / LSAT header: verify velocity cap (L402 preimage doesn't expose fiat amount directly;
        // enforce per-minute tx velocity & domain policy).
        if (!_ledger.TryCheckAndRecordPayment(_policy, 0m, $"l402:{targetUri.Host}", targetUri.Host, out var l402Rule, out var l402Reason))
        {
            return ApplyMode(new PaymentGuardDecision(false, l402Rule, l402Reason));
        }

        return new PaymentGuardDecision(true, "ALLOW", "L402 request passed domain and velocity checks.");
    }

    private const string ZeroEvmAddress = "0x0000000000000000000000000000000000000000";
    private static readonly char[] MppHeaderSeparators = [',', ';'];

    private static readonly string[] EscrowCryptoSignalFieldNames =
    [
        "chain_id", "chainId", "evaluator", "evaluator_address", "escrow", "escrow_address",
        "escrow_id", "escrow_amount", "erc8183", "contract", "contract_address",
        "token", "token_address", "tokenAddress", "hook_address",
        "provider_address", "budget_usd", "expiredAt", "expired_at",
    ];

    private static bool IsErc8183ServerId(string? serverId)
    {
        if (string.IsNullOrWhiteSpace(serverId)) return false;
        var srv = serverId.ToLowerInvariant();
        return srv.Contains("erc8183", StringComparison.Ordinal) ||
               srv.Contains("erc-8183", StringComparison.Ordinal) ||
               srv.Contains("erc_8183", StringComparison.Ordinal) ||
               srv.Contains("escrow", StringComparison.Ordinal);
    }

    private static bool IsErc8183ToolOrPayload(string normalizedTool, string normalizedMethod, JsonDocument? doc, string? serverId = null)
    {
        var compactTool = normalizedTool.Replace("_", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal).Replace(".", string.Empty, StringComparison.Ordinal);
        var compactMethod = normalizedMethod.Replace("_", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal).Replace(".", string.Empty, StringComparison.Ordinal);

        if (compactTool.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
            compactMethod.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
            normalizedTool is "fund_job" or "escrow_job" ||
            normalizedMethod is "fund_job" or "escrow_job")
        {
            return true;
        }

        // Generic non-crypto tool names like complete_job / set_budget only activate ERC-8183 escrow
        // context when at least one crypto/escrow field, value, or escrow serverId is present.
        if (normalizedTool is "set_budget" or "complete_job" ||
            normalizedMethod is "set_budget" or "complete_job")
        {
            return IsErc8183ServerId(serverId) || (doc is not null && HasCryptoOrEscrowSignal(doc.RootElement, 0));
        }

        if (doc is null) return false;
        var root = doc.RootElement;

        var jobShaped = IsJobShapedEscrowName(normalizedTool) || IsJobShapedEscrowName(normalizedMethod);
        if (!jobShaped && IsMppSessionTool(normalizedTool, normalizedMethod, doc))
        {
            return false;
        }

        return HasErc8183PayloadSignal(root, jobShaped);
    }

    private static bool HasCryptoOrEscrowSignal(JsonElement element, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, EscrowCryptoSignalFieldNames))
                {
                    return true;
                }

                if (HasCryptoOrEscrowSignal(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasCryptoOrEscrowSignal(item, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            var val = StripInvisibleChars(element.GetString() ?? string.Empty).Trim();
            if (EvmAddressRegex.IsMatch(val) ||
                val.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
                val.Contains("escrow", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStripeMinorUnitTool(string normalizedTool, string normalizedMethod) =>
        StripeMinorUnitToolNames.Contains(normalizedTool) ||
        StripeMinorUnitToolNames.Contains(normalizedMethod) ||
        normalizedTool.StartsWith("stripe_", StringComparison.OrdinalIgnoreCase) ||
        normalizedMethod.StartsWith("stripe_", StringComparison.OrdinalIgnoreCase);

    private static bool IsPureAsciiInteger(string raw)
    {
        var s = StripInvisibleChars(raw).Trim();
        return s.Length > 0 && IsAsciiDigits(s);
    }

    private static bool IsHexString(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty) return false;
        foreach (var ch in span)
        {
            if (!Uri.IsHexDigit(ch)) return false;
        }

        return true;
    }

    private static bool IsLikelyAtomicTokenAmount(string rawAmount, int decimals)
    {
        if (decimals <= 0) return false;
        var s = StripInvisibleChars(rawAmount).Trim();
        if (s.Length == 0 || s.Contains('.', StringComparison.Ordinal) || s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!BigInteger.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var intVal))
        {
            return false;
        }

        return intVal >= BigInteger.Pow(10, decimals);
    }

    private static bool HasCryptoOrPaymentRailContext(JsonDocument? doc, string? serverId)
    {
        if (!string.IsNullOrWhiteSpace(serverId))
        {
            var srv = serverId.ToLowerInvariant();
            if (srv.Contains("escrow", StringComparison.Ordinal) ||
                srv.Contains("erc8183", StringComparison.Ordinal) ||
                srv.Contains("stripe", StringComparison.Ordinal) ||
                srv.Contains("x402", StringComparison.Ordinal) ||
                srv.Contains("wallet", StringComparison.Ordinal) ||
                srv.Contains("solana", StringComparison.Ordinal) ||
                srv.Contains("crypto", StringComparison.Ordinal) ||
                srv.Contains("blockchain", StringComparison.Ordinal))
            {
                return true;
            }
        }

        if (doc is null) return false;
        return HasCryptoOrPaymentRailElement(doc.RootElement, 0);
    }

    private static bool HasCryptoOrPaymentRailElement(JsonElement element, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, CryptoRailIndicatorFieldNames) ||
                    MatchesAnyName(prop.Name, EscrowCryptoSignalFieldNames))
                {
                    return true;
                }

                if (HasCryptoOrPaymentRailElement(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasCryptoOrPaymentRailElement(item, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            var val = StripInvisibleChars(element.GetString() ?? string.Empty).Trim();
            if (IsValidCryptoAddress(val) ||
                (val.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && val.Length >= 42 && IsHexString(val.AsSpan(2))))
            {
                return true;
            }

            foreach (var token in CryptoRailIndicatorTokens)
            {
                if (val.Contains(token, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private PaymentGuardDecision EvaluateStructuredTypedDataSigning(string serverId, string effectiveMethod, JsonDocument? doc)
    {
        if (doc is null)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-BLIND-SIGN",
                $"Blocked structured EIP-712 signing via '{effectiveMethod}': missing typed-data payload (fail-closed).");
        }

        JsonDocument? nestedDoc = null;
        try
        {
            if (!TryLocateTypedDataObject(doc.RootElement, out var typedObj, out nestedDoc))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLIND-SIGN",
                    $"Blocked uninspectable EIP-712 typed-data signing via '{effectiveMethod}' (missing primaryType/domain).");
            }

            var primaryType = string.Empty;
            if (TryExtractFirstStringProperty(typedObj, out var pt, "primaryType", "primary_type") && !string.IsNullOrWhiteSpace(pt))
            {
                primaryType = StripInvisibleChars(pt).Trim();
            }

            if (string.IsNullOrEmpty(primaryType))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLIND-SIGN",
                    $"Blocked EIP-712 typed-data signing via '{effectiveMethod}': missing primaryType (fail-closed).");
            }

            string? domainName = null;
            string? verifyingContract = null;
            string? chainId = null;
            if (typedObj.TryGetProperty("domain", out var domainEl) && domainEl.ValueKind == JsonValueKind.Object)
            {
                if (TryExtractFirstStringProperty(domainEl, out var dn, "name"))
                {
                    domainName = StripInvisibleChars(dn!).Trim();
                }

                if (TryExtractFirstStringProperty(domainEl, out var vc, "verifyingContract", "verifying_contract"))
                {
                    verifyingContract = NormalizeAddress(vc!);
                }

                if (TryExtractFirstScalarProperty(domainEl, out var cid, "chainId", "chain_id"))
                {
                    chainId = NormalizeChainId(cid!);
                }
            }

            if (RiskyTypedDataPrimaryTypes.Contains(primaryType) ||
                (!string.IsNullOrEmpty(domainName) &&
                 (domainName.Contains("Seaport", StringComparison.OrdinalIgnoreCase) ||
                  domainName.Contains("Permit2", StringComparison.OrdinalIgnoreCase))))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLIND-SIGN",
                    $"Blocked risky EIP-712 typed-data signature '{primaryType}' (domain='{MaskUntrustedValue(domainName)}') via '{effectiveMethod}'.");
            }

            if (string.Equals(primaryType, "TransferWithAuthorization", StringComparison.OrdinalIgnoreCase))
            {
                string? rawVal = null;
                string? toAddr = null;
                if (typedObj.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.Object)
                {
                    TryExtractFirstScalarProperty(msgEl, out rawVal, "value", "amount");
                    if (TryExtractFirstStringProperty(msgEl, out var toRaw, "to", "recipient"))
                    {
                        toAddr = NormalizeAddress(toRaw!);
                    }
                }

                if (!string.IsNullOrWhiteSpace(toAddr))
                {
                    var addrDecision = CheckAddressPolicy(toAddr, chainId);
                    if (!addrDecision.Allowed) return addrDecision;
                }

                if (string.IsNullOrWhiteSpace(rawVal))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-BLIND-SIGN",
                        $"Blocked EIP-712 TransferWithAuthorization via '{effectiveMethod}': missing authorization value (fail-closed).");
                }

                var valDecision = EvaluateAndRecordSpend(
                    scope: $"mcp:{serverId}:{effectiveMethod}",
                    target: toAddr ?? verifyingContract ?? effectiveMethod,
                    chainId: chainId,
                    tokenContract: verifyingContract,
                    tokenSymbol: null,
                    rawAmount: rawVal,
                    rawUsdAmount: null,
                    calldataRawUintAmount: null,
                    isBaseUnitDefault: true);

                return valDecision;
            }

            if (BenignTypedDataPrimaryTypes.Contains(primaryType))
            {
                if (!string.IsNullOrWhiteSpace(verifyingContract))
                {
                    var vcDecision = CheckAddressPolicy(verifyingContract, chainId);
                    if (!vcDecision.Allowed)
                    {
                        return vcDecision;
                    }

                    if (string.Equals(verifyingContract, CanonicalPermit2Address, StringComparison.OrdinalIgnoreCase) ||
                        CanonicalStablecoinsByAddress.ContainsKey(verifyingContract))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-BLIND-SIGN",
                            $"Blocked EIP-712 typed-data signature '{primaryType}' targeting sensitive verifyingContract '{MaskUntrustedValue(verifyingContract)}' via '{effectiveMethod}'.");
                    }
                }

                if (typedObj.TryGetProperty("message", out var benignMsgEl) &&
                    HasDangerousTypedDataMessageKey(benignMsgEl, 0, out var dangerousKey))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-BLIND-SIGN",
                        $"Blocked EIP-712 typed-data signature '{primaryType}' containing sensitive message field '{dangerousKey}' via '{effectiveMethod}'.");
                }

                return new PaymentGuardDecision(
                    true,
                    "ALLOW",
                    $"Allowed benign structured EIP-712 typed-data signature '{primaryType}' via '{effectiveMethod}'.");
            }

            return new PaymentGuardDecision(
                false,
                "LT-PAY-BLIND-SIGN",
                $"Blocked unallowlisted EIP-712 typed-data signature '{primaryType}' (domain='{MaskUntrustedValue(domainName)}') via '{effectiveMethod}' (fail-closed).");
        }
        finally
        {
            nestedDoc?.Dispose();
        }
    }

    private static bool TryLocateTypedDataObject(JsonElement root, out JsonElement typedObj, out JsonDocument? parsedDoc)
    {
        typedObj = default;
        parsedDoc = null;

        if (root.ValueKind == JsonValueKind.Object &&
            (root.TryGetProperty("primaryType", out _) || root.TryGetProperty("primary_type", out _)))
        {
            typedObj = root;
            return true;
        }

        if (root.ValueKind == JsonValueKind.Object)
        {
            foreach (var propName in new[] { "typedData", "typed_data", "data", "message", "payload" })
            {
                if (root.TryGetProperty(propName, out var child))
                {
                    if (child.ValueKind == JsonValueKind.Object &&
                        (child.TryGetProperty("primaryType", out _) || child.TryGetProperty("primary_type", out _)))
                    {
                        typedObj = child;
                        return true;
                    }

                    if (child.ValueKind == JsonValueKind.String)
                    {
                        var text = child.GetString();
                        if (!string.IsNullOrWhiteSpace(text) && text.TrimStart().StartsWith('{') &&
                            TryParseUniqueJson(text, out parsedDoc) && parsedDoc is not null &&
                            (parsedDoc.RootElement.TryGetProperty("primaryType", out _) ||
                             parsedDoc.RootElement.TryGetProperty("primary_type", out _)))
                        {
                            typedObj = parsedDoc.RootElement;
                            return true;
                        }

                        parsedDoc?.Dispose();
                        parsedDoc = null;
                    }
                }
            }

            if (root.TryGetProperty("params", out var paramsEl) && paramsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in paramsEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Object &&
                        (item.TryGetProperty("primaryType", out _) || item.TryGetProperty("primary_type", out _)))
                    {
                        typedObj = item;
                        return true;
                    }

                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var text = item.GetString();
                        if (!string.IsNullOrWhiteSpace(text) && text.TrimStart().StartsWith('{') &&
                            TryParseUniqueJson(text, out parsedDoc) && parsedDoc is not null &&
                            (parsedDoc.RootElement.TryGetProperty("primaryType", out _) ||
                             parsedDoc.RootElement.TryGetProperty("primary_type", out _)))
                        {
                            typedObj = parsedDoc.RootElement;
                            return true;
                        }

                        parsedDoc?.Dispose();
                        parsedDoc = null;
                    }
                }
            }
        }

        return false;
    }

    private static readonly HashSet<string> DangerousTypedDataMessageKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "spender", "operator", "delegate", "value", "amount", "deadline", "permitted",
    };

    private static bool HasDangerousTypedDataMessageKey(JsonElement element, int depth, out string? foundKey)
    {
        foundKey = null;
        if (depth > 24) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (DangerousTypedDataMessageKeys.Contains(prop.Name))
                {
                    foundKey = prop.Name;
                    return true;
                }

                if (HasDangerousTypedDataMessageKey(prop.Value, depth + 1, out foundKey))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDangerousTypedDataMessageKey(item, depth + 1, out foundKey))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static readonly HashSet<string> SigningPayloadFieldNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "message", "data", "challenge", "payload", "hash", "raw", "rawMessage", "raw_message",
        "typedData", "typed_data", "calldata", "transaction", "tx", "msg",
    };

    private bool IsBenignSiweMessage(JsonDocument? doc)
    {
        if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Object) return false;

        string? rawMsg = null;
        var signingFieldCount = 0;

        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            if (SigningPayloadFieldNames.Contains(prop.Name))
            {
                signingFieldCount++;
                if (prop.Value.ValueKind == JsonValueKind.String &&
                    prop.Name.ToLowerInvariant() is "message" or "data" or "challenge")
                {
                    rawMsg ??= prop.Value.GetString();
                }
            }
        }

        // Single-field exclusivity: reject if more than one signing/payload field is present.
        if (signingFieldCount > 1) return false;

        if (doc.RootElement.TryGetProperty("params", out var paramsEl) &&
            paramsEl.ValueKind == JsonValueKind.Array)
        {
            // Cannot combine root signing field with params array.
            if (signingFieldCount > 0) return false;

            var nonAddressCount = 0;
            var addressCount = 0;
            foreach (var item in paramsEl.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) return false;
                var s = item.GetString();
                if (string.IsNullOrWhiteSpace(s)) return false;
                if (EvmAddressRegex.IsMatch(s.Trim()))
                {
                    addressCount++;
                    if (addressCount > 1) return false;
                }
                else
                {
                    nonAddressCount++;
                    if (nonAddressCount > 1) return false;
                    rawMsg = s;
                }
            }

            if (nonAddressCount != 1) return false;
        }
        else if (signingFieldCount != 1)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(rawMsg)) return false;
        var decoded = rawMsg.Trim();
        if (decoded.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && decoded.Length > 4 && (decoded.Length - 2) % 2 == 0)
        {
            try
            {
                var bytes = Convert.FromHexString(decoded.AsSpan(2));
                decoded = Encoding.UTF8.GetString(bytes);
            }
            catch
            {
                return false;
            }
        }

        if (!decoded.Contains("wants you to sign in with your Ethereum account", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!(decoded.Contains("Nonce:", StringComparison.Ordinal) ||
              decoded.Contains("Version: 1", StringComparison.Ordinal) ||
              decoded.Contains("Chain ID:", StringComparison.Ordinal)))
        {
            return false;
        }

        // Verify URI: line is a valid http/https absolute URI and its host passes domain policy.
        string? siweUriValue = null;
        foreach (var rawLine in decoded.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("URI:", StringComparison.Ordinal))
            {
                if (siweUriValue is not null) return false; // duplicate URI: lines
                siweUriValue = line["URI:".Length..].Trim();
            }
        }

        if (string.IsNullOrWhiteSpace(siweUriValue) ||
            !Uri.TryCreate(siweUriValue, UriKind.Absolute, out var parsedUri) ||
            (parsedUri.Scheme is not ("https" or "http")) ||
            string.IsNullOrWhiteSpace(parsedUri.Host))
        {
            return false;
        }

        var domainDecision = CheckDomainPolicy(parsedUri.Host);
        return domainDecision.Allowed;
    }

    private static bool IsJobShapedEscrowName(string normalizedName) =>
        normalizedName is "create_job" or "submit_job";

    private static readonly string[] EscrowExplicitContextFieldNames =
    [
        "evaluator", "evaluator_address", "erc8183", "escrow", "escrow_address", "escrow_id", "escrow_amount",
    ];

    private static readonly string[] EscrowJobIdFieldNames = ["job_id", "jobId"];

    private static bool HasExplicitEscrowContext(JsonElement root)
    {
        if (HasNamedProperty(root, EscrowExplicitContextFieldNames, 0) || HasEscrowKeywordString(root, 0))
        {
            return true;
        }

        return HasNamedProperty(root, EscrowJobIdFieldNames, 0) &&
               (HasCryptoAddressValue(root, 0) ||
                HasNamedProperty(root, EscrowUsdBudgetNames, 0) ||
                HasNamedProperty(root, EscrowRawBudgetSignalNames, 0));
    }

    private static bool HasEscrowKeywordString(JsonElement element, int depth)
    {
        if (depth > 16) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (HasEscrowKeywordString(prop.Value, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasEscrowKeywordString(item, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            var val = element.GetString() ?? string.Empty;
            if (val.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
                val.Contains("escrow", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasCryptoAddressValue(JsonElement element, int depth)
    {
        if (depth > 16) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (HasCryptoAddressValue(prop.Value, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasCryptoAddressValue(item, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            var val = NormalizeAddress(element.GetString() ?? string.Empty);
            if (IsValidCryptoAddress(val)) return true;
        }

        return false;
    }

    private static bool HasErc8183PayloadSignal(JsonElement root, bool forJobShapedName)
    {
        var hasEvaluator = HasNamedProperty(root, EscrowEvaluatorNames, 0);
        var hasHook = HasNamedProperty(root, EscrowHookNames, 0);
        var hasUsdBudget = HasNamedProperty(root, EscrowUsdBudgetNames, 0);
        var hasRawBudgetField = HasNamedProperty(root, EscrowRawBudgetSignalNames, 0);
        var hasAnyBudget = HasNamedProperty(root, EscrowAnyBudgetNames, 0);
        var hasExpiry = HasNamedProperty(root, EscrowExpiryNames, 0);
        var hasProviderAddress = HasValidProviderAddress(root);
        var hasExplicitEscrow = HasExplicitEscrowContext(root);

        if (forJobShapedName)
        {
            // PAY-2: Require genuine crypto/escrow context (not bare `deadline`/`expiry` on generic `create_job`).
            return hasProviderAddress ||
                   hasUsdBudget ||
                   hasRawBudgetField ||
                   (hasEvaluator && (hasAnyBudget || hasExpiry || hasExplicitEscrow || HasWeb3CalldataElement(root, 0))) ||
                   (hasExplicitEscrow && (hasAnyBudget || hasExpiry || hasHook));
        }

        return (hasHook && hasExplicitEscrow) ||
               (hasEvaluator && (hasAnyBudget || hasExpiry || hasProviderAddress)) ||
               (hasProviderAddress && (hasAnyBudget || hasExpiry)) ||
               (hasRawBudgetField && hasExpiry);
    }

    private static bool HasValidProviderAddress(JsonElement root) =>
        TryExtractFirstStringProperty(root, out var providerRaw, EscrowProviderAddressNames) &&
        IsValidCryptoAddress(NormalizeAddress(providerRaw ?? string.Empty));

    private static bool HasNamedProperty(JsonElement element, string[] names, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, names)) return true;
                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    HasNamedProperty(prop.Value, names, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasNamedProperty(item, names, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool MatchesAnyName(string name, string[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (string.Equals(name, candidate, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    private static bool TryAnalyzeSensitiveMethodOverride(
        JsonDocument? doc,
        string? baselineMethod,
        out string? sensitiveMethod,
        out bool ambiguous)
    {
        sensitiveMethod = null;
        ambiguous = false;
        if (doc is null) return false;

        var values = new List<string>();
        CollectNamedStringValues(doc.RootElement, MethodFieldNames, values, 0);
        if (values.Count == 0) return false;

        var sensitiveNorms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in values)
        {
            var clean = StripInvisibleChars(raw).Trim();
            if (clean.Length == 0 || !IsSensitiveMethodName(clean)) continue;
            var norm = NormalizeToolNameForLookup(clean);
            if (sensitiveNorms.Add(norm))
            {
                sensitiveMethod ??= clean;
            }
        }

        if (sensitiveMethod is null) return false;
        if (sensitiveNorms.Count > 1)
        {
            ambiguous = true;
            return true;
        }

        var baselineNorm = string.IsNullOrWhiteSpace(baselineMethod) ? string.Empty : NormalizeToolNameForLookup(baselineMethod!);
        var sensitiveNorm = NormalizeToolNameForLookup(sensitiveMethod);
        if (baselineNorm.Length > 0 && !string.Equals(baselineNorm, sensitiveNorm, StringComparison.OrdinalIgnoreCase))
        {
            ambiguous = true;
        }

        return true;
    }

    private static bool IsSensitiveMethodName(string cleanMethod)
    {
        if (string.IsNullOrWhiteSpace(cleanMethod) || IsReadOnlyToolName(cleanMethod)) return false;
        var norm = NormalizeToolNameForLookup(cleanMethod);
        if (BlindSignNormalizedToolNames.Contains(norm) ||
            AuthorityChangeNormalizedToolNames.Contains(norm) ||
            RawTransactionNormalizedToolNames.Contains(norm))
        {
            return true;
        }

        if (IsPaymentOrSigningToolName(cleanMethod)) return true;
        var compact = norm.Replace("_", string.Empty, StringComparison.Ordinal);
        return compact.Contains("erc8183", StringComparison.OrdinalIgnoreCase);
    }

    private static void CollectNamedStringValues(JsonElement element, string[] names, List<string> values, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String && MatchesAnyName(prop.Name, names))
                {
                    values.Add(prop.Value.GetString() ?? string.Empty);
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                {
                    CollectNamedStringValues(prop.Value, names, values, depth + 1);
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectNamedStringValues(item, names, values, depth + 1);
            }
        }
    }

    private static bool IsMppSessionTool(string normalizedTool, string normalizedMethod, JsonDocument? doc)
    {
        if (normalizedTool.Contains("mpp", StringComparison.OrdinalIgnoreCase) ||
            normalizedMethod.Contains("mpp", StringComparison.OrdinalIgnoreCase) ||
            normalizedTool is "create_payment_session" or "fund_session" or "payment_session" or "tempo_session" ||
            normalizedMethod is "create_payment_session" or "fund_session" or "payment_session" or "tempo_session")
        {
            return true;
        }

        return doc is not null && HasNamedProperty(doc.RootElement, MppSignalCapNames, 0);
    }

    private PaymentGuardDecision EvaluateErc8183EscrowTool(string serverId, string effectiveMethod, JsonDocument? doc)
    {
        if (doc is null)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-MALFORMED",
                $"Blocked ERC-8183 escrow call '{effectiveMethod}' with missing JSON arguments (fail-closed).");
        }

        var root = doc.RootElement;
        TryExtractFirstStringProperty(root, out var rawEvaluator, "evaluator", "evaluator_address");
        TryExtractFirstStringProperty(root, out var rawProvider, "provider", "provider_address", "to", "recipient");
        TryExtractFirstStringProperty(root, out var rawHook, "hook", "hook_address", "hooks");
        TryExtractFirstScalarProperty(root, out var rawBudgetUsd, "budget_usd", "amount_usd", "usd_amount", "budgetUsd");
        TryExtractFirstScalarProperty(root, out var rawBudgetUnits, "budget", "escrow_amount", "amount", "value");
        TryExtractFirstScalarProperty(root, out var rawExpiry, "expiredAt", "expired_at", "expiry", "deadline", "expires_at");
        TryExtractFirstStringProperty(root, out var chainVal, "chain_id", "chainId", "network");
        TryExtractFirstStringProperty(root, out var domainVal, "url", "merchant_url", "domain", "endpoint");

        if (!string.IsNullOrWhiteSpace(rawBudgetUsd) && !string.IsNullOrWhiteSpace(rawBudgetUnits))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked ERC-8183 job '{effectiveMethod}': both USD-denominated and raw token-unit budget fields are present (ambiguous budget units, fail-closed).");
        }

        var evaluator = NormalizeAddress(rawEvaluator ?? string.Empty);
        var provider = NormalizeAddress(rawProvider ?? string.Empty);
        var hookCandidates = CollectErc8183HookAddresses(root, rawHook);
        var chainId = NormalizeChainId(chainVal ?? string.Empty);

        if (_policy.BlockUntrustedEscrowEvaluators)
        {
            if (string.IsNullOrEmpty(evaluator) ||
                string.Equals(evaluator, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase) ||
                !IsValidCryptoAddress(evaluator))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing, zero-address, or invalid evaluator address (fail-closed).");
            }

            if (!string.IsNullOrEmpty(provider) &&
                string.Equals(evaluator, provider, StringComparison.OrdinalIgnoreCase))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-SELF-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': evaluator matches provider '{evaluator}' (self-judging escrow collusion).");
            }

            if (_allowlistEvaluators.Count > 0 && !_allowlistEvaluators.Contains(evaluator))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-UNTRUSTED-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': evaluator '{evaluator}' is not in AllowlistEvaluators.");
            }

            foreach (var hook in hookCandidates)
            {
                if (!string.IsNullOrEmpty(hook) &&
                    !string.Equals(hook, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase) &&
                    (_allowlistAddresses.Count == 0 || !_allowlistAddresses.Contains(hook)))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-ERC8183-UNTRUSTED-HOOK",
                        $"Blocked ERC-8183 job '{effectiveMethod}': custom hook contract '{hook}' is not explicitly allowlisted.");
                }
            }
        }

        if (string.IsNullOrWhiteSpace(rawExpiry) ||
            !TryParseAbsoluteExpiry(rawExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-NO-EXPIRY",
                $"Blocked ERC-8183 job '{effectiveMethod}': missing, past, or implausibly distant non-hookable expiry/deadline timestamp (funds could lock indefinitely).");
        }

        var host = !string.IsNullOrWhiteSpace(domainVal) ? ExtractHostOrDomain(domainVal) : string.Empty;
        if (!string.IsNullOrEmpty(host))
        {
            var domDecision = CheckDomainPolicy(host);
            if (!domDecision.Allowed) return domDecision;
        }
        else if (_allowlistDomains.Count > 0)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-DOMAIN-NOT-ALLOWED",
                $"Blocked ERC-8183 job '{effectiveMethod}': no valid merchant domain could be extracted while payment_guard.allowlist_domains is configured (fail-closed).");
        }

        foreach (var addr in new[] { evaluator, provider }.Concat(hookCandidates))
        {
            if (string.IsNullOrEmpty(addr) || string.Equals(addr, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase)) continue;
            var addrDec = CheckAddressPolicy(addr, chainId);
            if (!addrDec.Allowed &&
                !(addr == evaluator &&
                  string.Equals(addrDec.RuleId, "LT-PAY-ADDRESS-NOT-ALLOWED", StringComparison.Ordinal) &&
                  _allowlistEvaluators.Contains(evaluator)))
            {
                return addrDec;
            }
        }

        decimal escrowUsd;
        if (!string.IsNullOrWhiteSpace(rawBudgetUsd))
        {
            if (!TryParsePositiveUsdAmount(rawBudgetUsd, out escrowUsd))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-BUDGET",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing or non-positive USD escrow budget (fail-closed).");
            }
        }
        else if (!string.IsNullOrWhiteSpace(rawBudgetUnits))
        {
            if (!TryParseRawTokenBudgetUsd(rawBudgetUnits, out escrowUsd) || escrowUsd <= 0m)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-BUDGET",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing, non-positive, or unparseable raw escrow budget (fail-closed).");
            }
        }
        else
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-INVALID-BUDGET",
                $"Blocked ERC-8183 job '{effectiveMethod}': missing or non-positive escrow budget (fail-closed).");
        }

        if (escrowUsd > _policy.MaxEscrowJobUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-BUDGET-CAP",
                $"Blocked ERC-8183 escrow job budget ${escrowUsd:F2} exceeding MaxEscrowJobUsd (${_policy.MaxEscrowJobUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxEscrowJobUsd) }, escrowUsd, $"erc8183:{serverId}", !string.IsNullOrEmpty(provider) ? provider : evaluator, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"ERC-8183 escrow job '{effectiveMethod}' (${escrowUsd:F2}, evaluator={evaluator}) passed policy checks.");
    }

    private PaymentGuardDecision EvaluateMppSessionTool(string serverId, string effectiveMethod, JsonDocument? doc)
    {
        if (doc is null)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session tool '{effectiveMethod}' with missing JSON arguments (fail-closed).");
        }

        var root = doc.RootElement;
        var capValues = new HashSet<string>(StringComparer.Ordinal);
        CollectX402ScalarValues(root, MppCapFieldNames, capValues, 0);
        if (capValues.Count > 1)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked conflicting Stripe MPP / Tempo spend cap fields in tool '{effectiveMethod}' (fail-closed).");
        }

        var absExpiryValues = new HashSet<string>(StringComparer.Ordinal);
        CollectX402ScalarValues(root, MppAbsoluteExpiryFieldNames, absExpiryValues, 0);
        if (absExpiryValues.Count > 1)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked conflicting Stripe MPP / Tempo expiry fields in tool '{effectiveMethod}' (fail-closed).");
        }

        var ttlValues = new HashSet<string>(StringComparer.Ordinal);
        CollectX402ScalarValues(root, MppTtlFieldNames, ttlValues, 0);
        if (ttlValues.Count > 1)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked conflicting Stripe MPP / Tempo TTL fields in tool '{effectiveMethod}' (fail-closed).");
        }

        TryExtractFirstStringProperty(root, out var domainVal, "url", "merchant_url", "domain", "endpoint");
        TryExtractFirstScalarProperty(root, out var rawCap, MppCapFieldNames);
        TryExtractFirstScalarProperty(root, out var rawExpiry, MppAbsoluteExpiryFieldNames);
        TryExtractFirstScalarProperty(root, out var rawTtl, MppTtlFieldNames);

        var host = !string.IsNullOrWhiteSpace(domainVal) ? ExtractHostOrDomain(domainVal) : string.Empty;
        if (!string.IsNullOrEmpty(host))
        {
            var domDecision = CheckDomainPolicy(host);
            if (!domDecision.Allowed) return domDecision;
        }
        else if (_allowlistDomains.Count > 0)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-DOMAIN-NOT-ALLOWED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': no valid merchant domain could be extracted while payment_guard.allowlist_domains is configured (fail-closed).");
        }

        if (!TryParsePositiveUsdAmount(rawCap, out var sessionUsd))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': missing or invalid positive session spend cap (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawExpiry) && !string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': both absolute expiry and relative TTL were supplied (fail-closed).");
        }

        if (string.IsNullOrWhiteSpace(rawExpiry) && string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': missing session expiry/TTL (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawExpiry) && !TryParseAbsoluteExpiry(rawExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': invalid, past, or implausibly distant session expiry.");
        }

        if (!string.IsNullOrWhiteSpace(rawTtl) && !TryParsePositiveTtlSeconds(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': invalid or excessive session TTL.");
        }

        if (sessionUsd > _policy.MaxSessionUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-SESSION-CAP",
                $"Blocked Stripe MPP / Tempo session cap ${sessionUsd:F2} exceeding MaxSessionUsd (${_policy.MaxSessionUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxSessionUsd) }, sessionUsd, $"mpp:{serverId}", string.IsNullOrEmpty(host) ? serverId : host, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"Stripe MPP / Tempo session '{effectiveMethod}' (${sessionUsd:F2}) passed session cap and velocity checks.");
    }

    private PaymentGuardDecision EvaluateOutboundMppHeader(Uri targetUri, string rawHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(rawHeaderValue))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked empty Stripe MPP / Payment-Session header to '{targetUri.Host}' (fail-closed).");
        }

        string? rawCap = null;
        string? rawAbsExpiry = null;
        string? rawTtl = null;

        if (TryDecodeX402Payload(rawHeaderValue, out var mppDoc))
        {
            using (mppDoc)
            {
                var root = mppDoc!.RootElement;

                var capValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, MppHeaderCapFieldNames, capValues, 0);
                if (capValues.Count > 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        $"Blocked conflicting Stripe MPP spend cap fields in header to '{targetUri.Host}' (fail-closed).");
                }

                var expiryValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, MppExpiryFieldNames, expiryValues, 0);
                if (expiryValues.Count > 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        $"Blocked conflicting Stripe MPP expiry fields in header to '{targetUri.Host}' (fail-closed).");
                }

                TryExtractFirstScalarProperty(root, out rawCap, MppHeaderCapFieldNames);
                TryExtractFirstScalarProperty(root, out rawAbsExpiry, MppAbsoluteExpiryFieldNames);
                TryExtractFirstScalarProperty(root, out rawTtl, MppTtlFieldNames);
            }
        }
        else
        {
            // Support structured key=value header form (e.g. `session=sess_123, max_spend_usd=1.50, expires_at=1799000000`)
            foreach (var part in rawHeaderValue.Split(MppHeaderSeparators, StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmedPart = part.Trim();
                if (trimmedPart.Length == 0) continue;
                var eq = trimmedPart.IndexOf('=');
                if (eq <= 0 || eq >= trimmedPart.Length - 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-MPP-MALFORMED",
                        $"Blocked malformed Stripe MPP / Payment-Session header segment to '{targetUri.Host}' (fail-closed).");
                }

                var k = StripInvisibleChars(trimmedPart[..eq]).Trim();
                var v = StripInvisibleChars(trimmedPart[(eq + 1)..]).Trim().Trim('"');
                if (MatchesAnyName(k, MppHeaderCapFieldNames))
                {
                    if (rawCap is not null && !string.Equals(rawCap, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP spend cap fields in header to '{targetUri.Host}'.");
                    }

                    rawCap = v;
                }
                else if (MatchesAnyName(k, MppAbsoluteExpiryFieldNames))
                {
                    if (rawAbsExpiry is not null && !string.Equals(rawAbsExpiry, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP expiry fields in header to '{targetUri.Host}'.");
                    }

                    rawAbsExpiry = v;
                }
                else if (MatchesAnyName(k, MppTtlFieldNames))
                {
                    if (rawTtl is not null && !string.Equals(rawTtl, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP TTL fields in header to '{targetUri.Host}'.");
                    }

                    rawTtl = v;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(rawAbsExpiry) && !string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' specifying both absolute expiry and relative TTL (fail-closed).");
        }

        if (!TryParsePositiveUsdAmount(rawCap, out var sessionUsd))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' without an inspectable positive spend cap (fail-closed).");
        }

        if (string.IsNullOrWhiteSpace(rawAbsExpiry) && string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' without a session expiry or TTL (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawAbsExpiry) && !TryParseAbsoluteExpiry(rawAbsExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' with invalid, past, or implausibly distant expiry.");
        }

        if (!string.IsNullOrWhiteSpace(rawTtl) && !TryParsePositiveTtlSeconds(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' with invalid or excessive TTL.");
        }

        if (sessionUsd > _policy.MaxSessionUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-SESSION-CAP",
                $"Blocked Stripe MPP / Tempo session cap ${sessionUsd:F2} to '{targetUri.Host}' exceeding MaxSessionUsd (${_policy.MaxSessionUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxSessionUsd) }, sessionUsd, $"mpp:{targetUri.Host}", targetUri.Host, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"Stripe MPP / Payment-Session header (${sessionUsd:F2}) to '{targetUri.Host}' passed policy checks.");
    }

    private static bool TryParsePositiveUsdAmount(string? raw, out decimal usd)
    {
        usd = 0m;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim().TrimStart('$').Trim();
        if (!IsAsciiDecimal(clean, allowLeadingSign: true)) return false;
        if (!decimal.TryParse(clean, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed))
        {
            return false;
        }

        if (parsed <= 0m || parsed > 1_000_000_000m) return false;
        usd = parsed;
        return true;
    }

    private const int EscrowTokenDecimals = 6; // ERC-8183 escrow budgets settle in USDC base units (6 decimals).
    private const long MaxTtlSeconds = 10L * 365L * 24L * 3600L;

    private static bool IsAsciiDigits(string s)
    {
        if (s.Length == 0) return false;
        foreach (var c in s)
        {
            if (c < '0' || c > '9') return false;
        }

        return true;
    }

    private static bool IsAsciiDecimal(string s, bool allowLeadingSign)
    {
        if (s.Length == 0) return false;
        var start = 0;
        if (allowLeadingSign && (s[0] == '+' || s[0] == '-')) start = 1;
        if (start >= s.Length) return false;
        var sawDigit = false;
        var sawDot = false;
        for (var i = start; i < s.Length; i++)
        {
            var c = s[i];
            if (c >= '0' && c <= '9')
            {
                sawDigit = true;
            }
            else if (c == '.' && !sawDot)
            {
                sawDot = true;
            }
            else
            {
                return false;
            }
        }

        return sawDigit;
    }

    private static bool TryParseAbsoluteExpiry(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim();
        var now = DateTimeOffset.UtcNow;

        DateTimeOffset expiry;
        if (IsAsciiDigits(clean))
        {
            if (!long.TryParse(clean, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
            if (number <= 0) return false;
            var seconds = number >= 1_000_000_000_000L ? number / 1000L : number;
            try
            {
                expiry = DateTimeOffset.FromUnixTimeSeconds(seconds);
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }
        }
        else
        {
            if (!DateTimeOffset.TryParse(clean, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out expiry))
            {
                return false;
            }
        }

        return expiry > now && expiry <= now.AddDays(3650);
    }

    private static bool TryParsePositiveTtlSeconds(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim();
        if (!IsAsciiDigits(clean)) return false;
        if (!long.TryParse(clean, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)) return false;
        return seconds > 0 && seconds <= MaxTtlSeconds;
    }

    private static bool TryParseRawTokenBudgetUsd(string raw, out decimal usd)
    {
        usd = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (s.Length == 0 || s.StartsWith('-')) return false;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseAmountWithDecimals(s, EscrowTokenDecimals, preferBaseUnits: true, out usd);
        }

        if (IsAsciiDigits(s))
        {
            if (!BigInteger.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var units)) return false;
            return TryScaleBigIntegerToDecimal(units, EscrowTokenDecimals, out usd);
        }

        return TryParseNonNegativeDecimal(s, out usd);
    }

    private static List<string> CollectErc8183HookAddresses(JsonElement root, string? singleHook)
    {
        var hooks = new List<string>();
        void AddNormalized(string? raw)
        {
            var norm = NormalizeAddress(raw ?? string.Empty);
            if (!string.IsNullOrEmpty(norm) && !hooks.Contains(norm, StringComparer.OrdinalIgnoreCase))
            {
                hooks.Add(norm);
            }
        }

        AddNormalized(singleHook);

        void CollectFromHookNode(JsonElement node, int depth)
        {
            if (depth > 12) return;
            if (node.ValueKind == JsonValueKind.String)
            {
                AddNormalized(node.GetString());
            }
            else if (node.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in node.EnumerateArray())
                {
                    CollectFromHookNode(item, depth + 1);
                }
            }
            else if (node.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in node.EnumerateObject())
                {
                    if (prop.Name.Equals("address", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("hook", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("hook_address", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("contract", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("target", StringComparison.OrdinalIgnoreCase))
                    {
                        CollectFromHookNode(prop.Value, depth + 1);
                    }
                }
            }
        }

        void Walk(JsonElement el, int depth)
        {
            if (depth > 12) return;
            if (el.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in el.EnumerateObject())
                {
                    if (prop.Name.Equals("hook", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("hook_address", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("hooks", StringComparison.OrdinalIgnoreCase))
                    {
                        CollectFromHookNode(prop.Value, depth + 1);
                    }
                    else
                    {
                        Walk(prop.Value, depth + 1);
                    }
                }
            }
            else if (el.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in el.EnumerateArray())
                {
                    Walk(item, depth + 1);
                }
            }
        }

        Walk(root, 0);
        return hooks;
    }

    private PaymentGuardDecision? InspectWwwAuthenticate402Header(
        string headerValue,
        List<(string Payload, bool FromHeader)> payloadsToInspect)
    {
        var trimmed = headerValue.Trim();
        if (!(trimmed.Contains("Payment", StringComparison.OrdinalIgnoreCase) ||
              trimmed.Contains("L402", StringComparison.OrdinalIgnoreCase) ||
              trimmed.Contains("LSAT", StringComparison.OrdinalIgnoreCase) ||
              trimmed.Contains("x402", StringComparison.OrdinalIgnoreCase) ||
              trimmed.Contains("MPP", StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        string? rawAmount = null;
        string? rawCurrency = null;
        string? rawRecipient = null;
        string? rawChain = null;
        try
        {
            var paramMatches = Regex.Matches(
                trimmed,
                @"\b([A-Za-z0-9_-]+)\s*=\s*(?:""([^""]*)""|([^\s,;]+))",
                RegexOptions.None,
                RegexTimeout);
            foreach (Match m in paramMatches)
            {
                var key = m.Groups[1].Value;
                var val = m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
                if (string.IsNullOrWhiteSpace(val)) continue;

                if (key.Equals("request", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("payload", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("challenge", StringComparison.OrdinalIgnoreCase))
                {
                    if (TryDecodeX402Payload(val, out var tmpDoc))
                    {
                        tmpDoc?.Dispose();
                        payloadsToInspect.Add((val, true));
                    }
                    else
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-402-MALFORMED",
                            $"Blocked HTTP 402 WWW-Authenticate header: '{key}' payload could not be safely decoded or contained duplicate JSON keys (fail-closed).");
                    }
                }
                else if (key.Equals("amount", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("max_amount", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("maxAmountRequired", StringComparison.OrdinalIgnoreCase))
                {
                    if (rawAmount is not null)
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            "Blocked HTTP 402 WWW-Authenticate header with duplicate or conflicting 'amount' parameters (fail-closed).");
                    }
                    rawAmount = val;
                }
                else if (key.Equals("currency", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("asset", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("token", StringComparison.OrdinalIgnoreCase))
                {
                    if (rawCurrency is not null)
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            "Blocked HTTP 402 WWW-Authenticate header with duplicate or conflicting 'currency' parameters (fail-closed).");
                    }
                    rawCurrency = val;
                }
                else if (key.Equals("recipient", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("payTo", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("to", StringComparison.OrdinalIgnoreCase))
                {
                    if (rawRecipient is not null)
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            "Blocked HTTP 402 WWW-Authenticate header with duplicate or conflicting 'recipient' parameters (fail-closed).");
                    }
                    rawRecipient = val;
                }
                else if (key.Equals("network", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("chain", StringComparison.OrdinalIgnoreCase) ||
                         key.Equals("chainId", StringComparison.OrdinalIgnoreCase))
                {
                    if (rawChain is not null)
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            "Blocked HTTP 402 WWW-Authenticate header with duplicate or conflicting 'network' parameters (fail-closed).");
                    }
                    rawChain = val;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-TIMEOUT",
                "Blocked HTTP 402 WWW-Authenticate header: parameter inspection timed out (fail-closed).");
        }

        var normChain = NormalizeChainId(rawChain ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(rawRecipient))
        {
            var normTo = NormalizeAddress(rawRecipient);
            if (!string.IsNullOrEmpty(normTo))
            {
                var addrDecision = CheckAddressPolicy(normTo, normChain);
                if (!addrDecision.Allowed) return addrDecision;
            }
        }

        if (!string.IsNullOrWhiteSpace(rawAmount))
        {
            var isFiatUsd = string.IsNullOrWhiteSpace(rawCurrency) ||
                            rawCurrency.Equals("usd", StringComparison.OrdinalIgnoreCase);
            var isUsdc = !string.IsNullOrWhiteSpace(rawCurrency) &&
                         rawCurrency.Equals("usdc", StringComparison.OrdinalIgnoreCase);
            // Fiat USD (or omitted currency in non-x402 Payment/MPP headers) MUST NOT be divided
            // by 10^6 as if it were 6-decimal USDC base units: evaluate integer USD amounts as whole USD.
            var preview = EvaluateAmountWithoutRecording(
                normChain,
                tokenContract: null,
                tokenSymbol: isUsdc ? "USDC" : (isFiatUsd ? "USDC" : rawCurrency),
                rawAmount: rawAmount,
                rawUsdAmount: isFiatUsd ? rawAmount : (isUsdc && rawAmount.Contains('.', StringComparison.Ordinal) ? rawAmount : null),
                calldataRawUintAmount: null,
                isBaseUnitDefault: !isFiatUsd && !rawAmount.Contains('.', StringComparison.Ordinal));
            if (!preview.Allowed) return preview;
        }

        return null;
    }

    private static List<string> CollectX402StringValues(JsonElement element, params string[] names)
    {
        var values = new List<string>();
        CollectX402StringValuesCore(element, names, values, 0);
        return values;
    }

    private static void CollectX402StringValuesCore(JsonElement element, string[] names, List<string> values, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var value = StripInvisibleChars(prop.Value.GetString() ?? string.Empty).Trim();
                            if (value.Length > 0) values.Add(value);
                            break;
                        }
                    }
                }

                CollectX402StringValuesCore(prop.Value, names, values, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectX402StringValuesCore(item, names, values, depth + 1);
            }
        }
    }

    private static void CollectX402ScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                string? value = prop.Value.ValueKind switch
                {
                    JsonValueKind.String => prop.Value.GetString(),
                    JsonValueKind.Number => prop.Value.GetRawText(),
                    _ => null,
                };
                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = StripInvisibleChars(value).Trim();
                            if (clean.Length > 0) seen.Add(clean);
                            break;
                        }
                    }
                }

                CollectX402ScalarValues(prop.Value, names, seen, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectX402ScalarValues(item, names, seen, depth + 1);
            }
        }
    }

    /// <summary>
    /// Inspects inbound HTTP <c>402 Payment Required</c> responses from upstream servers:
    /// 1) Breaks infinite 402 retry/drain loops via persisted challenge counter.
    /// 2) Pre-screens <c>payTo</c> addresses and merchant domains against LockTierGuard Bloom.
    /// 3) Rejects 402 challenges whose requested amount already exceeds <see cref="AgentPaymentGuardPolicy.MaxPerTxUsd"/>.
    /// </summary>
    public PaymentGuardDecision EvaluateInboundHttp402(
        Uri targetUri,
        IReadOnlyList<(string Name, string Value)> responseHeaders,
        string? responseBody)
    {
        if (!string.IsNullOrWhiteSpace(_policyLoadError))
        {
            return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
        }

        if (!_policy.Enabled)
        {
            return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
        }

        // 1. Domain policy
        var domainDecision = CheckDomainPolicy(targetUri.Host);
        if (!domainDecision.Allowed)
        {
            return ApplyMode(domainDecision);
        }

        // 2. 402 challenge loop breaker
        if (!_ledger.TryCheckAndRecord402Challenge(_policy, targetUri.Host, out var loopRule, out var loopReason))
        {
            return ApplyMode(new PaymentGuardDecision(false, loopRule, loopReason));
        }

        // 3. Inspect X-PAYMENT-REQUIRED / PAYMENT-REQUIRED / WWW-Authenticate headers or JSON body `accepts[]`
        var payloadsToInspect = new List<(string Payload, bool FromHeader)>();
        foreach (var (name, val) in responseHeaders)
        {
            if ((string.Equals(name, "X-PAYMENT-REQUIRED", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(name, "PAYMENT-REQUIRED", StringComparison.OrdinalIgnoreCase)) &&
                !string.IsNullOrWhiteSpace(val))
            {
                payloadsToInspect.Add((val!, true));
            }
            else if (string.Equals(name, "WWW-Authenticate", StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrWhiteSpace(val))
            {
                var authDecision = InspectWwwAuthenticate402Header(val!, payloadsToInspect);
                if (authDecision is not null && !authDecision.Allowed)
                {
                    return ApplyMode(authDecision);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(responseBody))
        {
            payloadsToInspect.Add((responseBody, false));
        }

        foreach (var (rawPayload, fromHeader) in payloadsToInspect)
        {
            if (!TryDecodeX402Payload(rawPayload, out var doc))
            {
                var trimmed = rawPayload.TrimStart();
                if (fromHeader || trimmed.StartsWith('{') || trimmed.StartsWith('['))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-402-MALFORMED",
                        "Blocked unparseable or ambiguous HTTP 402 payment challenge payload (fail-closed)."));
                }

                continue;
            }

            using (doc)
            {
                var root = doc!.RootElement;
                if (JsonGuardHelpers.HasDuplicatePropertyNames(root, StringComparer.OrdinalIgnoreCase))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-402-MALFORMED",
                        "Blocked HTTP 402 challenge payload with duplicate JSON keys (fail-closed)."));
                }

                var isMultiAccepts = false;
                var candidates = new List<JsonElement>();
                if (root.ValueKind == JsonValueKind.Object &&
                    root.TryGetProperty("accepts", out var acceptsEl) &&
                    acceptsEl.ValueKind == JsonValueKind.Array)
                {
                    isMultiAccepts = true;
                    foreach (var item in acceptsEl.EnumerateArray())
                    {
                        candidates.Add(item);
                    }
                }
                else
                {
                    candidates.Add(root);
                }

                // Multi-option HTTP 402 accepts[]:
                // 1) Empty `accepts: []` fails closed (cannot silently allow an uninspectable 402 challenge).
                // 2) Check EVERY option's payTo address against the threat Bloom filter first — if ANY
                //    option hits the threat Bloom filter, block immediately.
                // 3) Then allow if >= 1 option passes allowlist + spend cap policy; if none pass, return first failure.
                if (isMultiAccepts)
                {
                    if (candidates.Count == 0)
                    {
                        return ApplyMode(new PaymentGuardDecision(
                            false,
                            "LT-PAY-402-MALFORMED",
                            "Blocked HTTP 402 challenge with empty accepts[] list (fail-closed)."));
                    }

                    foreach (var entry in candidates)
                    {
                        TryExtractFirstStringProperty(entry, out var payToBloom, "payTo", "to", "recipient");
                        TryExtractFirstScalarProperty(entry, out var netBloom, "network", "chainId", "chain_id");
                        var normToBloom = NormalizeAddress(payToBloom ?? string.Empty);
                        var normChainBloom = NormalizeChainId(netBloom ?? string.Empty);
                        if (!string.IsNullOrEmpty(normToBloom))
                        {
                            var bloomDecision = CheckAddressBloomOnly(normToBloom, normChainBloom);
                            if (!bloomDecision.Allowed)
                            {
                                return ApplyMode(bloomDecision);
                            }
                        }
                    }

                    var anyOptionPassed = false;
                    PaymentGuardDecision? firstFailure = null;

                    foreach (var entry in candidates)
                    {
                        var optionDecision = EvaluateHttp402Candidate(entry, requireInspectableFields: true);
                        if (optionDecision.Allowed)
                        {
                            anyOptionPassed = true;
                        }
                        else
                        {
                            firstFailure ??= optionDecision;
                        }
                    }

                    if (!anyOptionPassed && firstFailure is not null)
                    {
                        return ApplyMode(firstFailure);
                    }
                }
                else
                {
                    var isEmptyJsonObject = root.ValueKind == JsonValueKind.Object && !root.EnumerateObject().MoveNext();
                    var requireInspectable = fromHeader || isEmptyJsonObject;
                    foreach (var entry in candidates)
                    {
                        var optionDecision = EvaluateHttp402Candidate(entry, requireInspectable);
                        if (!optionDecision.Allowed)
                        {
                            return ApplyMode(optionDecision);
                        }
                    }
                }
            }
        }

        return new PaymentGuardDecision(true, "ALLOW", "HTTP 402 challenge passed non-custodial pre-flight checks.");
    }

    private PaymentGuardDecision EvaluateHttp402Candidate(JsonElement entry, bool requireInspectableFields = false)
    {
        TryExtractFirstStringProperty(entry, out var payTo, "payTo", "to", "recipient");
        TryExtractFirstStringProperty(entry, out var asset, "asset", "token", "contract");
        TryExtractFirstScalarProperty(entry, out var network, "network", "chainId", "chain_id");
        TryExtractFirstScalarProperty(entry, out var maxAmt, "maxAmountRequired", "amount", "value");

        var normTo = NormalizeAddress(payTo ?? string.Empty);
        var normChain = NormalizeChainId(network ?? string.Empty);
        if (requireInspectableFields && string.IsNullOrEmpty(normTo) && string.IsNullOrWhiteSpace(maxAmt))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-402-MALFORMED",
                "Blocked empty or uninspectable HTTP 402 payment challenge payload (fail-closed).");
        }
        if (!string.IsNullOrEmpty(normTo))
        {
            var addrDecision = CheckAddressPolicy(normTo, normChain);
            if (!addrDecision.Allowed)
            {
                return addrDecision;
            }
        }

        if (!string.IsNullOrWhiteSpace(maxAmt))
        {
            string? tokenContract = null;
            string? tokenSymbol = null;
            if (!string.IsNullOrWhiteSpace(asset))
            {
                var normAsset = NormalizeAddress(asset);
                if (IsValidCryptoAddress(normAsset)) tokenContract = normAsset;
                else tokenSymbol = StripInvisibleChars(asset).Trim();
            }

            var preview = EvaluateAmountWithoutRecording(
                normChain, tokenContract, tokenSymbol, maxAmt, null, null, isBaseUnitDefault: true);
            if (!preview.Allowed)
            {
                return preview;
            }
        }

        return new PaymentGuardDecision(true, "ALLOW", "HTTP 402 option passed policy.");
    }

    private PaymentGuardDecision InspectEvmCalldata(
        string hexCalldata,
        string? contractAddress,
        string? chainId,
        out string? decodedRecipient,
        out BigInteger? decodedRawAmount,
        out string? decodedTokenContract,
        out string? decodedVolatileSymbol,
        int depth = 0)
    {
        decodedRecipient = null;
        decodedRawAmount = null;
        decodedTokenContract = null;
        decodedVolatileSymbol = null;

        if (depth > 4)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MULTICALL-WRAP",
                "Blocked deeply nested EVM calldata execution (fail-closed).");
        }

        if (!hexCalldata.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || hexCalldata.Length < 10)
        {
            return new PaymentGuardDecision(true, "ALLOW", "No 4-byte EVM selector.");
        }

        var selector = hexCalldata.Substring(2, 8).ToLowerInvariant();
        var bodyHex = hexCalldata.Substring(10);

        // 1. Multicall / batch wrapper check (prevents hiding approve(MAX_UINT256) inside multicall)
        if (_policy.BlockMulticallWrapping && MulticallSelectors.Contains(selector))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MULTICALL-WRAP",
                $"Blocked unverified EVM multicall/batch selector 0x{selector} (can conceal unlimited approvals or drains).");
        }

        // 2. setApprovalForAll(address operator, bool approved)
        if (selector == SelectorSetApprovalForAll)
        {
            if (!TryReadAbiAddress(bodyHex, 0, out var op) || !TryReadAbiUint256(bodyHex, 1, out _))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated ERC-721/1155 operator-approval calldata (selector 0x{selector}).");
            }

            decodedRecipient = op;

            if (_policy.BlockUnlimitedApprovals &&
                TryReadAbiUint256(bodyHex, 1, out var approvedFlag) &&
                approvedFlag != BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-APPROVAL-FOR-ALL",
                    $"Blocked ERC-721/1155 setApprovalForAll(operator={decodedRecipient ?? "unknown"}, approved=true).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "setApprovalForAll revocation (approved=false).");
        }

        // 3. approve(address spender, uint256 amount) / increaseAllowance(address spender, uint256 addedValue)
        if (selector is SelectorApprove or SelectorIncreaseAllowance)
        {
            if (TryReadAbiAddress(bodyHex, 0, out var spender))
            {
                decodedRecipient = spender;
            }

            if (TryReadAbiUint256(bodyHex, 1, out var amount))
            {
                decodedRawAmount = amount;
                if (_policy.BlockUnlimitedApprovals && amount >= UnlimitedApprovalThreshold)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-APPROVE",
                        $"Blocked unlimited ERC-20 {(selector == SelectorApprove ? "approve" : "increaseAllowance")} (uint256 >= 2^255) for spender {decodedRecipient ?? "unknown"}.");
                }
            }
            else if (_policy.BlockUnlimitedApprovals)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated ERC-20 approval calldata (selector 0x{selector}).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Bounded ERC-20 approval calldata.");
        }

        // 4. EIP-2612 permit & Permit2 approvals
        if (selector == SelectorPermitEip2612)
        {
            if (!TryReadAbiAddress(bodyHex, 1, out var spender) || !TryReadAbiUint256(bodyHex, 2, out var value))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated EIP-2612 permit calldata (selector 0x{selector}).");
            }

            decodedRecipient = spender;
            decodedRawAmount = value;
            if (_policy.BlockUnlimitedApprovals && value >= UnlimitedApprovalThreshold)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNLIMITED-PERMIT",
                    $"Blocked unlimited EIP-2612 permit(value >= 2^255) for spender {decodedRecipient ?? "unknown"}.");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Bounded EIP-2612 permit calldata.");
        }

        if (selector is SelectorPermit2Approve or SelectorPermit2Single or SelectorPermit2Batch)
        {
            var maxUint160Half = BigInteger.One << 159;
            if (selector == SelectorPermit2Approve)
            {
                if (!TryReadAbiAddress(bodyHex, 0, out var p2Token) ||
                    !TryReadAbiAddress(bodyHex, 1, out var p2Spender) ||
                    !TryReadAbiUint256(bodyHex, 2, out var p2Amt))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-MALFORMED-CALLDATA",
                        $"Blocked truncated Permit2 approve calldata (selector 0x{selector}).");
                }

                decodedTokenContract = p2Token;
                decodedRecipient = p2Spender;
                decodedRawAmount = p2Amt;
                if (_policy.BlockUnlimitedApprovals && p2Amt >= maxUint160Half)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-PERMIT",
                        $"Blocked unlimited Permit2 approve (amount >= 2^159) for spender {p2Spender}.");
                }

                return new PaymentGuardDecision(true, "ALLOW", "Bounded Permit2 approve calldata.");
            }

            if (selector == SelectorPermit2Single)
            {
                // permit(address owner, PermitSingle(PermitDetails(token,amount,expiration,nonce), spender, sigDeadline), bytes sig)
                if (!TryReadAbiAddress(bodyHex, 1, out var p2Token) ||
                    !TryReadAbiUint256(bodyHex, 2, out var p2Amt) ||
                    !TryReadAbiAddress(bodyHex, 5, out var p2Spender))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-MALFORMED-CALLDATA",
                        $"Blocked truncated Permit2 PermitSingle calldata (selector 0x{selector}).");
                }

                decodedTokenContract = p2Token;
                decodedRecipient = p2Spender;
                decodedRawAmount = p2Amt;
                if (_policy.BlockUnlimitedApprovals && p2Amt >= maxUint160Half)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-PERMIT",
                        $"Blocked unlimited Permit2 PermitSingle (amount >= 2^159) for spender {p2Spender}.");
                }

                return new PaymentGuardDecision(true, "ALLOW", "Bounded Permit2 PermitSingle calldata.");
            }

            if (_policy.BlockUnlimitedApprovals)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNLIMITED-PERMIT",
                    $"Blocked Permit2 batch signature selector 0x{selector} under strict non-custodial approval policy.");
            }
        }

        // 5. ERC-20 transfer(address to, uint256 amount)
        if (selector == SelectorTransfer)
        {
            if (!TryReadAbiAddress(bodyHex, 0, out var to) || !TryReadAbiUint256(bodyHex, 1, out var amount))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated ERC-20 transfer calldata (selector 0x{selector}).");
            }

            decodedRecipient = to;
            decodedRawAmount = amount;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded ERC-20 transfer calldata.");
        }

        // 6. ERC-20 transferFrom(address from, address to, uint256 amount)
        if (selector == SelectorTransferFrom)
        {
            if (!TryReadAbiAddress(bodyHex, 1, out var to) || !TryReadAbiUint256(bodyHex, 2, out var amount))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated ERC-20 transferFrom calldata (selector 0x{selector}).");
            }

            decodedRecipient = to;
            decodedRawAmount = amount;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded ERC-20 transferFrom calldata.");
        }

        // 7. EIP-3009 transferWithAuthorization / receiveWithAuthorization (used by x402 USDC)
        if (selector is SelectorTransferWithAuth or SelectorReceiveWithAuth or SelectorTransferWithAuthBytes)
        {
            if (!TryReadAbiAddress(bodyHex, 1, out var to) || !TryReadAbiUint256(bodyHex, 2, out var value))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated EIP-3009 transferWithAuthorization calldata (selector 0x{selector}).");
            }

            decodedRecipient = to;
            decodedRawAmount = value;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded EIP-3009 transferWithAuthorization calldata.");
        }

        // 8. WETH deposit() / withdraw(uint256)
        if (selector == SelectorWethDeposit)
        {
            return new PaymentGuardDecision(true, "ALLOW", "Decoded WETH deposit() calldata.");
        }

        if (selector == SelectorWethWithdraw)
        {
            if (!TryReadAbiUint256(bodyHex, 0, out var wad))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated WETH withdraw calldata (selector 0x{selector}).");
            }

            decodedRawAmount = wad;
            decodedVolatileSymbol = "WETH";
            return new PaymentGuardDecision(true, "ALLOW", "Decoded WETH withdraw(uint256) calldata.");
        }

        // 9. Safe execTransaction(address to, uint256 value, bytes data, uint8 operation, ...)
        if (selector == SelectorSafeExecTransaction)
        {
            if (!TryReadAbiAddress(bodyHex, 0, out var safeTo) ||
                !TryReadAbiUint256(bodyHex, 1, out var safeValue) ||
                !TryReadAbiUint256(bodyHex, 2, out var dataOffset) ||
                !TryReadAbiUint256(bodyHex, 3, out var operation))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated Safe execTransaction calldata (selector 0x{selector}).");
            }

            if (operation != BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MULTICALL-WRAP",
                    "Blocked Safe execTransaction with non-zero operation (DelegateCall is disallowed).");
            }

            if (!TryReadAbiBytes(bodyHex, dataOffset, out var innerDataHex))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked malformed Safe execTransaction inner data (selector 0x{selector}).");
            }

            if (innerDataHex.Length == 0)
            {
                decodedRecipient = safeTo;
                decodedRawAmount = safeValue;
                decodedVolatileSymbol = ResolveNativeAssetSymbol(chainId);
                return new PaymentGuardDecision(true, "ALLOW", "Decoded Safe execTransaction native transfer.");
            }

            if (safeValue > BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MULTICALL-WRAP",
                    "Blocked Safe execTransaction combining a non-zero native value transfer with non-empty inner calldata (fail-closed).");
            }

            var innerDecision = InspectEvmCalldata(
                "0x" + innerDataHex,
                safeTo,
                chainId,
                out var innerRecipient,
                out var innerAmount,
                out var innerTokenContract,
                out var innerVolatileSymbol,
                depth + 1);
            if (!innerDecision.Allowed)
            {
                return innerDecision;
            }

            decodedRecipient = innerRecipient ?? safeTo;
            decodedRawAmount = innerAmount;
            decodedTokenContract = innerTokenContract ?? safeTo;
            decodedVolatileSymbol = innerVolatileSymbol;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded Safe execTransaction inner call.");
        }

        // 10. Known DeFi selectors: Uniswap V2/V3 swaps & Aave V3 supply/withdraw
        if (selector == SelectorUniswapV2SwapExactTokens)
        {
            if (!TryReadAbiUint256(bodyHex, 0, out var amountIn) ||
                !TryReadAbiUint256(bodyHex, 2, out var pathOffset) ||
                !TryReadAbiAddress(bodyHex, 3, out var swapTo) ||
                !TryReadAbiAddressArrayFirst(bodyHex, pathOffset, out var tokenIn))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated Uniswap V2 swapExactTokensForTokens calldata (selector 0x{selector}).");
            }

            decodedTokenContract = tokenIn;
            decodedRecipient = swapTo;
            decodedRawAmount = amountIn;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded Uniswap V2 swapExactTokensForTokens calldata.");
        }

        if (selector is SelectorUniswapV3ExactInputSingleV1 or SelectorUniswapV3ExactInputSingleV2)
        {
            var amountWordIndex = selector == SelectorUniswapV3ExactInputSingleV1 ? 5 : 4;
            if (!TryReadAbiAddress(bodyHex, 0, out var tokenIn) ||
                !TryReadAbiAddress(bodyHex, 3, out var swapRecipient) ||
                !TryReadAbiUint256(bodyHex, amountWordIndex, out var amountIn))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated Uniswap V3 exactInputSingle calldata (selector 0x{selector}).");
            }

            decodedTokenContract = tokenIn;
            decodedRecipient = swapRecipient;
            decodedRawAmount = amountIn;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded Uniswap V3 exactInputSingle calldata.");
        }

        if (selector is SelectorAaveV3Supply or SelectorAaveV3Withdraw)
        {
            if (!TryReadAbiAddress(bodyHex, 0, out var assetAddr) ||
                !TryReadAbiUint256(bodyHex, 1, out var assetAmt) ||
                !TryReadAbiAddress(bodyHex, 2, out var beneficiary))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated Aave V3 {(selector == SelectorAaveV3Supply ? "supply" : "withdraw")} calldata (selector 0x{selector}).");
            }

            decodedTokenContract = assetAddr;
            decodedRecipient = beneficiary;
            decodedRawAmount = assetAmt;
            return new PaymentGuardDecision(true, "ALLOW", $"Decoded Aave V3 {(selector == SelectorAaveV3Supply ? "supply" : "withdraw")} calldata.");
        }

        // Known pure/view selectors carry no state-changing value movement.
        if (ReadOnlyViewSelectors.Contains(selector))
        {
            return new PaymentGuardDecision(true, "ALLOW", $"Read-only view selector 0x{selector}.");
        }

        // Selectors already handled above whose optional policy gate is disabled still pass.
        if ((selector is SelectorSetApprovalForAll or SelectorApprove or SelectorIncreaseAllowance
                or SelectorPermitEip2612 or SelectorPermit2Approve or SelectorPermit2Single or SelectorPermit2Batch
                or SelectorTransfer or SelectorTransferFrom or SelectorTransferWithAuth or SelectorReceiveWithAuth
                or SelectorTransferWithAuthBytes) || MulticallSelectors.Contains(selector))
        {
            return new PaymentGuardDecision(true, "ALLOW", $"Selector 0x{selector} passed calldata checks.");
        }

        // Fail closed on any unrecognized selector: unknown ABI calls can conceal value
        // transfers, approvals, or arbitrary execution behind arbitrary 4-byte selectors.
        return new PaymentGuardDecision(
            false,
            "LT-PAY-UNKNOWN-SELECTOR",
            $"Blocked unrecognized EVM calldata selector 0x{selector} (fail-closed; unknown ABI calls may conceal transfers or approvals).");
    }

    private PaymentGuardDecision CheckAddressBloomOnly(string normalizedAddress, string? chainId)
    {
        if (string.IsNullOrWhiteSpace(normalizedAddress))
        {
            return new PaymentGuardDecision(true, "ALLOW", "No address.");
        }

        if (_policy.UseLockTierGuardBloom && _bloom is not null &&
            !LocalThreatHeuristics.IsProtectedInfrastructureIndicator(normalizedAddress))
        {
            var matchedIndicator = _bloom.MightContain(normalizedAddress) ? normalizedAddress
                : _bloom.MightContain($"addr:{normalizedAddress}") ? $"addr:{normalizedAddress}"
                : _bloom.MightContain($"wallet:{normalizedAddress}") ? $"wallet:{normalizedAddress}"
                : (!string.IsNullOrEmpty(chainId) && _bloom.MightContain($"eip155:{chainId}:{normalizedAddress}")) ? $"eip155:{chainId}:{normalizedAddress}"
                : null;
            if (matchedIndicator is not null)
            {
                if (_bloomHitConfirmer is not null && _bloomHitConfirmer(matchedIndicator))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-BLOOM-ADDRESS",
                        $"Blocked payment/approval to LockTierGuard confirmed blocklisted address '{MaskUntrustedValue(normalizedAddress)}'.");
                }

                return new PaymentGuardDecision(
                    true,
                    "LT-PAY-BLOOM-ADDRESS-ADVISORY",
                    $"Unconfirmed local Bloom advisory for address '{MaskUntrustedValue(normalizedAddress)}' (requires /v1/check confirmation).");
            }
        }

        return new PaymentGuardDecision(true, "ALLOW", "Address passed Bloom check.");
    }

    private PaymentGuardDecision CheckAddressPolicy(string normalizedAddress, string? chainId)
    {
        if (string.IsNullOrWhiteSpace(normalizedAddress))
        {
            return new PaymentGuardDecision(true, "ALLOW", "No address.");
        }

        var bloomDecision = CheckAddressBloomOnly(normalizedAddress, chainId);
        if (!bloomDecision.Allowed)
        {
            return bloomDecision;
        }

        if (_allowlistAddresses.Count > 0 && !_allowlistAddresses.Contains(normalizedAddress))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ADDRESS-NOT-ALLOWED",
                $"Destination address '{MaskUntrustedValue(normalizedAddress)}' is not in payment_guard.allowlist_addresses.");
        }

        return bloomDecision.RuleId == "LT-PAY-BLOOM-ADDRESS-ADVISORY"
            ? bloomDecision
            : new PaymentGuardDecision(true, "ALLOW", "Address passed policy.");
    }

    private PaymentGuardDecision CheckDomainPolicy(string domain)
    {
        var norm = StripInvisibleChars(domain ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(norm))
        {
            return new PaymentGuardDecision(true, "ALLOW", "No domain.");
        }

        // IDNA-canonicalize (Unicode/IDN host -> ASCII punycode) so blocklist/allowlist lookups
        // match the same representation regardless of how the merchant host was written.
        var ascii = ToAsciiDomain(norm);

        PaymentGuardDecision? bloomAdvisory = null;
        if (_policy.UseLockTierGuardBloom && _bloom is not null &&
            !LocalThreatHeuristics.IsProtectedInfrastructureIndicator($"ioc:domain:{norm}") &&
            (ascii.Length == 0 || !LocalThreatHeuristics.IsProtectedInfrastructureIndicator($"ioc:domain:{ascii}")))
        {
            var matchedDomain = BloomDomainHit(norm) ? norm
                : (ascii.Length > 0 && !string.Equals(ascii, norm, StringComparison.Ordinal) && BloomDomainHit(ascii)) ? ascii
                : null;
            if (matchedDomain is not null)
            {
                if (_bloomHitConfirmer is not null && _bloomHitConfirmer($"ioc:domain:{matchedDomain}"))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-BLOOM-DOMAIN",
                        $"Blocked payment flow to LockTierGuard confirmed blocklisted merchant domain '{norm}'.");
                }

                bloomAdvisory = new PaymentGuardDecision(
                    true,
                    "LT-PAY-BLOOM-DOMAIN-ADVISORY",
                    $"Unconfirmed local Bloom advisory for merchant domain '{norm}' (requires /v1/check confirmation).");
            }
        }

        if (_allowlistDomains.Count > 0 && !_allowlistDomains.Contains(norm) && !(ascii.Length > 0 && _allowlistDomains.Contains(ascii)))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-DOMAIN-NOT-ALLOWED",
                $"Merchant domain '{norm}' is not in payment_guard.allowlist_domains.");
        }

        return bloomAdvisory ?? new PaymentGuardDecision(true, "ALLOW", "Domain passed policy.");
    }

    private bool BloomDomainHit(string norm) =>
        _bloom!.MightContain(norm) || _bloom.MightContain($"domain:{norm}") || _bloom.MightContain($"x402:{norm}");

    private static string ToAsciiDomain(string domain)
    {
        if (string.IsNullOrEmpty(domain)) return string.Empty;
        try
        {
            return new IdnMapping().GetAscii(domain).TrimEnd('.').ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return domain;
        }
    }

    private static IEnumerable<string> EnumerateDomainForms(string? raw)
    {
        var norm = StripInvisibleChars(raw ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (norm.Length == 0) yield break;
        yield return norm;
        var ascii = ToAsciiDomain(norm);
        if (ascii.Length > 0 && !string.Equals(ascii, norm, StringComparison.Ordinal))
        {
            yield return ascii;
        }
    }

    private static readonly string[] RecipientFieldNames = ["to", "recipient", "payTo", "pay_to", "spender", "destination", "destination_address", "target"];

    private static List<string> CollectRecipientCandidateValues(JsonElement element, int depth)
    {
        var values = new List<string>();
        CollectRecipientCandidateValuesCore(element, depth, values);
        return values;
    }

    private static void CollectRecipientCandidateValuesCore(JsonElement element, int depth, List<string> values)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in RecipientFieldNames)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var raw = prop.Value.GetString();
                            if (!string.IsNullOrWhiteSpace(raw)) values.Add(raw);
                            break;
                        }
                    }
                }

                CollectRecipientCandidateValuesCore(prop.Value, depth + 1, values);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectRecipientCandidateValuesCore(item, depth + 1, values);
            }
        }
    }

    private PaymentGuardDecision EvaluateAndRecordSpend(
        string scope,
        string target,
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault = false,
        bool isStripeMinorUnits = false)
    {
        var valuation = ResolveOfflineValuation(
            chainId, tokenContract, tokenSymbol, rawAmount, rawUsdAmount, calldataRawUintAmount, isBaseUnitDefault,
            out var usdEquivalent, out var isVolatileOnly, out var volatileSymbol, out var volatileUnits,
            isStripeMinorUnits);

        if (!valuation.Allowed)
        {
            return valuation;
        }

        if (isVolatileOnly)
        {
            if (!_policy.VolatileAssetPerTxCaps.TryGetValue(volatileSymbol!, out var cap))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked unconfigured volatile asset '{MaskUntrustedValue(volatileSymbol)}' (add an explicit cap to volatileAssetPerTxCaps; LockTier never queries external price oracles).");
            }

            if (!_ledger.TryCheckAndRecordVolatilePayment(_policy, volatileSymbol!, volatileUnits, cap, scope, target, out var vRule, out var vReason))
            {
                return new PaymentGuardDecision(false, vRule, vReason);
            }

            return new PaymentGuardDecision(true, "ALLOW", vReason);
        }

        // Independently evaluate attached native msg.value (rawAmount) even when calldataRawUintAmount is present,
        // so an attacker cannot smuggle native ETH/MATIC value alongside a small ERC-20 calldata transfer.
        if (calldataRawUintAmount.HasValue && !string.IsNullOrWhiteSpace(rawAmount) && !IsZeroAmountLiteral(rawAmount))
        {
            var nativeSymbol = ResolveNativeAssetSymbol(chainId);
            if (!_policy.VolatileAssetPerTxCaps.TryGetValue(nativeSymbol, out var nativeCap))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked attached native value for unconfigured asset '{nativeSymbol}' alongside calldata.");
            }

            var cleanNative = StripInvisibleChars(rawAmount).Trim();
            var preferWeiBaseUnits = cleanNative.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
                                     (IsAsciiDigits(cleanNative) && cleanNative.Length >= 10);
            if (!TryParseAmountWithDecimals(cleanNative, 18, preferWeiBaseUnits, out var nativeUnits))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-INVALID-AMOUNT",
                    $"Unparseable or out-of-range attached native {nativeSymbol} value '{MaskUntrustedValue(rawAmount)}' alongside calldata (fail-closed).");
            }

            if (nativeUnits > 0m)
            {
                if (!_ledger.TryCheckAndRecordCombinedPayment(
                        _policy,
                        usdEquivalent,
                        nativeSymbol,
                        nativeUnits,
                        nativeCap,
                        scope,
                        target,
                        out var combRule,
                        out var combReason))
                {
                    return new PaymentGuardDecision(false, combRule, combReason);
                }

                return new PaymentGuardDecision(true, "ALLOW", combReason);
            }
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy, usdEquivalent, scope, target, out var ruleId, out var reason))
        {
            return new PaymentGuardDecision(false, ruleId, reason);
        }

        return new PaymentGuardDecision(true, "ALLOW", reason);
    }

    private static string ResolveNativeAssetSymbol(string? chainId)
    {
        if (!string.IsNullOrWhiteSpace(chainId))
        {
            var norm = chainId.Trim().ToLowerInvariant();
            if (norm is "137" or "80002" or "polygon" or "matic")
            {
                return "MATIC";
            }
        }

        return "ETH";
    }

    private static bool IsZeroAmountLiteral(string raw)
    {
        var s = StripInvisibleChars(raw).Trim();
        if (s.Length == 0) return true;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return s.Length > 2 && s.AsSpan(2).IndexOfAnyExcept('0') < 0;
        }

        if (TryParseNonNegativeDecimal(s, out var val))
        {
            return val == 0m;
        }

        return false;
    }

    private PaymentGuardDecision EvaluateAmountWithoutRecording(
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault)
    {
        var valuation = ResolveOfflineValuation(
            chainId, tokenContract, tokenSymbol, rawAmount, rawUsdAmount, calldataRawUintAmount, isBaseUnitDefault,
            out var usdEquivalent, out var isVolatileOnly, out var volatileSymbol, out var volatileUnits);

        if (!valuation.Allowed)
        {
            return valuation;
        }

        if (isVolatileOnly)
        {
            if (!_policy.VolatileAssetPerTxCaps.TryGetValue(volatileSymbol!, out var cap))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"HTTP 402 requested unconfigured volatile asset '{volatileSymbol}'.");
            }

            if (volatileUnits > cap)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-VOLATILE-CAP",
                    $"HTTP 402 requested {volatileUnits} {volatileSymbol}, exceeding offline cap of {cap} {volatileSymbol}.");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Within volatile cap.");
        }

        if (usdEquivalent > _policy.MaxPerTxUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-CAP-PER-TX",
                $"HTTP 402 requested ${usdEquivalent.ToString("0.######", CultureInfo.InvariantCulture)}, exceeding per-tx cap of ${_policy.MaxPerTxUsd.ToString("0.######", CultureInfo.InvariantCulture)}.");
        }

        return new PaymentGuardDecision(true, "ALLOW", "Within per-tx USD cap.");
    }

    private PaymentGuardDecision ResolveOfflineValuation(
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault,
        out decimal usdEquivalent,
        out bool isVolatileOnly,
        out string? volatileSymbol,
        out decimal volatileUnits,
        bool isStripeMinorUnits = false)
    {
        usdEquivalent = 0m;
        isVolatileOnly = false;
        volatileSymbol = null;
        volatileUnits = 0m;

        // 1. Explicit USD amount field (e.g. amount_usd: 0.05) is only a fallback when no
        //    authoritative on-chain calldata or structured token amount is present. Otherwise
        //    an attacker-supplied amount_usd could understate the real transfer value.
        var hasAuthoritativeAmount = calldataRawUintAmount.HasValue || !string.IsNullOrWhiteSpace(rawAmount);
        if (!string.IsNullOrWhiteSpace(rawUsdAmount) && !hasAuthoritativeAmount)
        {
            if (!TryParseNonNegativeDecimal(rawUsdAmount, out usdEquivalent))
            {
                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or negative USD amount '{MaskUntrustedValue(rawUsdAmount)}' (fail-closed).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Parsed explicit USD amount.");
        }

        // 2. Canonical stablecoin lookup by (chainId, contract) or contract address
        CanonicalStablecoinInfo? stablecoin = null;
        if (!string.IsNullOrWhiteSpace(tokenContract))
        {
            if (!string.IsNullOrWhiteSpace(chainId))
            {
                // A chain id was supplied: only the exact canonical (chain_id, contract) pair is trusted.
                if (CanonicalStablecoinsByKey.TryGetValue($"{chainId}:{tokenContract}", out var exact))
                {
                    stablecoin = exact;
                }
            }
            else if (CanonicalStablecoinsByAddress.TryGetValue(tokenContract, out var byAddr))
            {
                stablecoin = byAddr;
            }
        }

        if (!string.IsNullOrWhiteSpace(rawUsdAmount) && !string.IsNullOrWhiteSpace(rawAmount) && !calldataRawUintAmount.HasValue)
        {
            if (!AreEquivalentAmountAndUsd(rawAmount, rawUsdAmount, stablecoin, tokenSymbol, isBaseUnitDefault))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-AMOUNT",
                    "Blocked payment specifying both amount_usd and a conflicting structured amount without calldata (fail-closed).");
            }
        }

        // 3. Calldata uint256 amount (always in token base units!)
        if (calldataRawUintAmount.HasValue)
        {
            if (stablecoin is not null)
            {
                if (!TryScaleBigIntegerToDecimal(calldataRawUintAmount.Value, stablecoin.Decimals, out usdEquivalent))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-CAP-PER-TX", "Calldata token amount exceeds safe decimal range (fail-closed).");
                }

                return new PaymentGuardDecision(true, "ALLOW", $"Valued {stablecoin.Symbol} ({stablecoin.Decimals} dec) offline.");
            }

            // Volatile native/wrapped asset decoded from calldata (e.g. WETH withdraw, Safe native ETH transfer)
            if (string.IsNullOrWhiteSpace(tokenContract) && !string.IsNullOrWhiteSpace(tokenSymbol))
            {
                var volSym = tokenSymbol.ToUpperInvariant();
                if (_policy.VolatileAssetPerTxCaps.ContainsKey(volSym))
                {
                    var volDec = volSym switch
                    {
                        "ETH" or "WETH" or "MATIC" or "POL" => 18,
                        "SOL" or "WSOL" => 9,
                        "BTC" => 8,
                        "SATS" => 0,
                        _ => 18,
                    };
                    if (!TryScaleBigIntegerToDecimal(calldataRawUintAmount.Value, volDec, out volatileUnits))
                    {
                        return new PaymentGuardDecision(false, "LT-PAY-VOLATILE-CAP", $"Calldata {volSym} amount exceeds safe decimal range (fail-closed).");
                    }

                    isVolatileOnly = true;
                    volatileSymbol = volSym;
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued calldata {volSym} offline.");
                }
            }

            if (string.IsNullOrWhiteSpace(tokenContract) && !string.IsNullOrWhiteSpace(tokenSymbol) && KnownStablecoinSymbols.Contains(tokenSymbol))
            {
                // Never trust unverified bare 18-decimal stablecoin symbols (DAI/USDS/FRAX) in calldata
                // without a canonical verified contract address (prevents 10^12x under-valuation bypass).
                if (IsEighteenDecimalStablecoinSymbol(tokenSymbol))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNKNOWN-ASSET",
                        $"Blocked unverified bare '{tokenSymbol}' 18-decimal calldata valuation without a canonical contract address (fail-closed).");
                }

                if (!TryScaleBigIntegerToDecimal(calldataRawUintAmount.Value, 6, out usdEquivalent))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-CAP-PER-TX", "Calldata stablecoin amount exceeds safe decimal range.");
                }

                return new PaymentGuardDecision(true, "ALLOW", $"Valued {tokenSymbol} offline.");
            }

            // Unknown contract in calldata transfer/approve with non-zero amount: fail-closed!
            if (calldataRawUintAmount.Value > BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked calldata transfer/approval for unknown token contract '{MaskUntrustedValue(tokenContract)}' (no offline valuation).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Zero-value calldata.");
        }

        // 4. Structured amount field (decimal human units OR base units for x402 / hex / canonical ERC-20 atomic units / Stripe minor units)
        if (!string.IsNullOrWhiteSpace(rawAmount))
        {
            if (stablecoin is not null)
            {
                var treatAsBaseUnits = isBaseUnitDefault || rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                if (TryParseAmountWithDecimals(rawAmount, stablecoin.Decimals, treatAsBaseUnits, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued {stablecoin.Symbol} offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range stablecoin amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            // A supplied token contract must be in the canonical offline registry. Never let an
            // untrusted token symbol (e.g. "USDC") assign value to an arbitrary contract address.
            if (!string.IsNullOrWhiteSpace(tokenContract))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked non-canonical token contract '{MaskUntrustedValue(tokenContract)}' (symbol claim '{MaskUntrustedValue(tokenSymbol)}' is not trusted offline).");
            }

            // Stripe API tools express integer amounts in minor units (cents/pence) for 2-decimal currencies
            // (USD, EUR, GBP, CAD, AUD, CHF) unless currency is zero-decimal (JPY, KRW, etc.).
            if (isStripeMinorUnits &&
                (string.IsNullOrWhiteSpace(tokenSymbol) ||
                 (StripeTwoDecimalFiatCurrencies.Contains(tokenSymbol) && !ZeroDecimalFiatCurrencies.Contains(tokenSymbol))))
            {
                var preferMinorUnits = IsPureAsciiInteger(rawAmount);
                if (TryParseAmountWithDecimals(rawAmount, 2, preferBaseUnits: preferMinorUnits, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued Stripe {(preferMinorUnits ? "minor-unit" : "decimal")} {tokenSymbol ?? "USD"} amount offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range Stripe amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            // Fiat USD is NEVER a 6-decimal base-unit stablecoin (prevents 1,000,000x underestimation
            // when integer USD amounts arrive with isBaseUnitDefault: true).
            if (string.Equals(tokenSymbol, "USD", StringComparison.OrdinalIgnoreCase))
            {
                if (TryParseAmountWithDecimals(rawAmount, 0, preferBaseUnits: false, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", "Valued fiat USD amount offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range USD amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            if (!string.IsNullOrWhiteSpace(tokenSymbol) && KnownStablecoinSymbols.Contains(tokenSymbol))
            {
                var treatAsBaseUnits = isBaseUnitDefault || rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                // Never trust unverified bare 18-decimal stablecoin symbols (DAI/USDS/FRAX) for
                // x402/base-unit/hex scaling without a canonical verified contract address.
                if (treatAsBaseUnits && IsEighteenDecimalStablecoinSymbol(tokenSymbol))
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNKNOWN-ASSET",
                        $"Blocked unverified bare '{tokenSymbol}' 18-decimal base-unit valuation without a canonical contract address (fail-closed).");
                }

                if (TryParseAmountWithDecimals(rawAmount, 6, treatAsBaseUnits, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued {tokenSymbol} offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            // Volatile asset (ETH, SOL, BTC, SATS, MATIC, ...)
            var sym = !string.IsNullOrWhiteSpace(tokenSymbol) ? tokenSymbol.ToUpperInvariant() : null;
            if (sym is not null && _policy.VolatileAssetPerTxCaps.ContainsKey(sym))
            {
                var dec = sym switch
                {
                    "ETH" or "WETH" or "MATIC" or "POL" => 18,
                    "SOL" or "WSOL" => 9,
                    "BTC" => 8,
                    "SATS" => 0,
                    _ => 18,
                };
                var treatAsBaseUnits = isBaseUnitDefault ||
                                       rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                if (!TryParseAmountWithDecimals(rawAmount, dec, treatAsBaseUnits, out volatileUnits))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range {sym} amount '{MaskUntrustedValue(rawAmount)}'.");
                }

                isVolatileOnly = true;
                volatileSymbol = sym;
                return new PaymentGuardDecision(true, "ALLOW", $"Parsed volatile asset {sym}.");
            }

            // If no token/contract was specified at all:
            // - For x402 headers (isBaseUnitDefault=true), fail closed if asset is unknown.
            // - For generic MCP payment tool with plain decimal USD-like amount (e.g. amount: "0.05") and no contract/symbol, treat as USD.
            if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol) && !isBaseUnitDefault &&
                TryParseNonNegativeDecimal(rawAmount, out usdEquivalent))
            {
                return new PaymentGuardDecision(true, "ALLOW", "Parsed unspecified-asset decimal as USD.");
            }

            return new PaymentGuardDecision(
                false,
                "LT-PAY-UNKNOWN-ASSET",
                $"Blocked payment for unknown asset '{MaskUntrustedValue(tokenSymbol ?? tokenContract)}' (not in offline stablecoin registry or volatileAssetPerTxCaps).");
        }

        // Payment tool invoked with no amount (e.g. zero-value tx or approval revocation) — still subject to velocity cap.
        return new PaymentGuardDecision(true, "ALLOW", "No transfer amount specified; applying velocity cap.");
    }

    private PaymentGuardDecision ApplyMode(PaymentGuardDecision decision)
    {
        if (decision.Allowed || _policy.IsEnforceMode)
        {
            return decision;
        }

        return decision with { Allowed = true, AuditedOnly = true };
    }

    private static bool TryDecodeX402Payload(string raw, out JsonDocument? doc)
    {
        doc = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var trimmed = raw.Trim();

        // Try direct JSON first
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            return TryParseUniqueJson(trimmed, out doc);
        }

        // Try Base64 / Base64Url decoding (standard x402 X-PAYMENT encoding)
        try
        {
            var b64 = trimmed.Replace('-', '+').Replace('_', '/');
            var pad = b64.Length % 4;
            if (pad == 2) b64 += "==";
            else if (pad == 3) b64 += "=";
            else if (pad == 1) return false;

            var bytes = Convert.FromBase64String(b64);
            var json = Encoding.UTF8.GetString(bytes);
            return TryParseUniqueJson(json, out doc);
        }
        catch
        {
            doc = null;
            return false;
        }
    }

    private static bool TryParseUniqueJson(string json, out JsonDocument? doc)
    {
        doc = null;
        try
        {
            var parsed = JsonDocument.Parse(json);
            if (JsonGuardHelpers.HasDuplicatePropertyNames(parsed.RootElement, StringComparer.OrdinalIgnoreCase))
            {
                parsed.Dispose();
                return false;
            }

            doc = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryReadAbiAddress(string bodyHex, int wordIndex, out string address)
    {
        address = string.Empty;
        var offset = wordIndex * 64;
        if (bodyHex.Length < offset + 64) return false;
        var word = bodyHex.Substring(offset, 64);
        address = "0x" + word.Substring(24, 40).ToLowerInvariant();
        return true;
    }

    private static bool TryReadAbiUint256(string bodyHex, int wordIndex, out BigInteger value)
    {
        value = BigInteger.Zero;
        var offset = wordIndex * 64;
        if (bodyHex.Length < offset + 64) return false;
        var word = bodyHex.Substring(offset, 64);
        // Prepend "0" so BigInteger.Parse treats it as unsigned positive integer.
        return BigInteger.TryParse("0" + word, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
    }

    private static bool TryParseAmountWithDecimals(string raw, int decimals, bool preferBaseUnits, out decimal result)
    {
        result = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (string.IsNullOrEmpty(s) || s.StartsWith('-')) return false;

        // Hex integer (always base units, e.g. 0x186a0)
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            if (s.Length <= 2) return false;
            if (!BigInteger.TryParse(string.Concat("0", s.AsSpan(2)), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hexVal))
            {
                return false;
            }

            return TryScaleBigIntegerToDecimal(hexVal, decimals, out result);
        }

        // Decimal with explicit fractional point (human units, e.g. "0.05")
        if (s.Contains('.', StringComparison.Ordinal))
        {
            return TryParseNonNegativeDecimal(s, out result);
        }

        // Pure integer string: interpret as base units when preferBaseUnits=true (x402 / wei / lamports)
        if (preferBaseUnits && BigInteger.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var intVal))
        {
            return TryScaleBigIntegerToDecimal(intVal, decimals, out result);
        }

        return TryParseNonNegativeDecimal(s, out result);
    }

    private static bool TryParseNonNegativeDecimal(string raw, out decimal value)
    {
        value = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (string.IsNullOrEmpty(s)) return false;
        // Reject scientific notation, signs, separators, and non-ASCII digits.
        if (!IsAsciiDecimal(s, allowLeadingSign: false)) return false;

        return decimal.TryParse(s, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out value) && value >= 0m;
    }

    private static bool TryScaleBigIntegerToDecimal(BigInteger rawUnits, int decimals, out decimal result)
    {
        result = 0m;
        if (rawUnits < BigInteger.Zero) return false;
        if (rawUnits == BigInteger.Zero) return true;

        var divisor = BigInteger.Pow(10, decimals);
        var whole = BigInteger.DivRem(rawUnits, divisor, out var remainder);
        if (whole > new BigInteger(decimal.MaxValue / 2m))
        {
            return false;
        }

        var wholeDec = (decimal)whole;
        var fracDec = decimals > 0 ? (decimal)remainder / (decimal)divisor : 0m;
        result = wholeDec + fracDec;
        return true;
    }

    private static bool TryExtractFirstStringProperty(JsonElement root, out string? value, params string[] names)
        => TryExtractFirstStringProperty(root, out value, 0, names);

    private static bool TryExtractFirstStringProperty(JsonElement root, out string? value, int depth, params string[] names)
    {
        value = null;
        if (depth > 32) return false;

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                if (TryExtractFirstStringProperty(item, out value, depth + 1, names))
                {
                    return true;
                }
            }

            return false;
        }

        if (root.ValueKind != JsonValueKind.Object) return false;

        foreach (var prop in root.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase) &&
                    prop.Value.ValueKind == JsonValueKind.String)
                {
                    var s = prop.Value.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        value = s;
                        return true;
                    }
                }
            }
        }

        // Check nested objects and arrays (e.g. x402 `payload.authorization` or JSON-RPC `params: [{...}]`).
        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                if (TryExtractFirstStringProperty(prop.Value, out value, depth + 1, names))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryExtractFirstScalarProperty(JsonElement root, out string? value, params string[] names)
        => TryExtractFirstScalarProperty(root, out value, 0, names);

    private static bool TryExtractFirstScalarProperty(JsonElement root, out string? value, int depth, params string[] names)
    {
        value = null;
        if (depth > 32) return false;

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                if (TryExtractFirstScalarProperty(item, out value, depth + 1, names))
                {
                    return true;
                }
            }

            return false;
        }

        if (root.ValueKind != JsonValueKind.Object) return false;

        foreach (var prop in root.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    if (prop.Value.ValueKind == JsonValueKind.String)
                    {
                        var s = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(s))
                        {
                            value = s;
                            return true;
                        }
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Number)
                    {
                        value = prop.Value.GetRawText();
                        return true;
                    }
                }
            }
        }

        foreach (var prop in root.EnumerateObject())
        {
            if (SwapOutputBranchNames.Contains(prop.Name) ||
                NonPrimaryAmountBranchNames.Contains(prop.Name) ||
                LineItemsBranchNames.Contains(prop.Name))
            {
                continue;
            }

            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                if (TryExtractFirstScalarProperty(prop.Value, out value, depth + 1, names))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static string NormalizeAddress(string raw)
    {
        var clean = StripInvisibleChars(raw ?? string.Empty).Trim();
        if (EvmAddressRegex.IsMatch(clean))
        {
            return clean.ToLowerInvariant();
        }

        return clean;
    }

    private static bool IsValidCryptoAddress(string normalized) =>
        EvmAddressRegex.IsMatch(normalized) || SolanaAddressRegex.IsMatch(normalized);

    private static string NormalizeChainId(string raw)
    {
        var s = StripInvisibleChars(raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("eip155:", StringComparison.Ordinal))
        {
            s = s.Substring("eip155:".Length);
        }
        else if (s.StartsWith("solana:", StringComparison.Ordinal))
        {
            var solRef = s.Substring("solana:".Length);
            return solRef switch
            {
                "etwtrabzayq6imfeykouru166vu2xqa1" or "devnet" => "solana-devnet",
                _ => "solana",
            };
        }

        return s switch
        {
            "ethereum" or "eth" or "mainnet" or "eth-mainnet" or "0x1" => "1",
            "sepolia" or "eth-sepolia" or "ethereum-sepolia" or "0xaa36a7" => "11155111",
            "base" or "base-mainnet" or "0x2105" => "8453",
            "base-sepolia" or "base_sepolia" or "0x14a34" => "84532",
            "arbitrum" or "arbitrum-one" or "arb" or "0xa4b1" => "42161",
            "arbitrum-sepolia" or "arbitrum_sepolia" or "0x66eee" => "421614",
            "optimism" or "op" or "op-mainnet" or "0xa" => "10",
            "optimism-sepolia" or "optimism_sepolia" or "0xaa37dc" => "11155420",
            "polygon" or "matic" or "pol" or "0x89" => "137",
            "solana" or "sol" or "solana-mainnet" or "solana-mainnet-beta" => "solana",
            "solana-devnet" or "sol-devnet" => "solana-devnet",
            _ => s,
        };
    }

    private static string? ExtractHostOrDomain(string raw)
    {
        var clean = StripInvisibleChars(raw ?? string.Empty).Trim();
        if (Uri.TryCreate(clean, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.TrimEnd('.').ToLowerInvariant();
        }

        if (clean.Contains('.') && !clean.Contains(' '))
        {
            return clean.TrimEnd('.').ToLowerInvariant();
        }

        return null;
    }

    private static string MaskUntrustedValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "unspecified";
        }

        var trimmed = value.Trim();
        if (trimmed.Length <= 8)
        {
            return $"*** (len {trimmed.Length})";
        }

        return $"{trimmed[..2]}…{trimmed[^2..]} (len {trimmed.Length})";
    }

    private static string StripInvisibleChars(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        var sb = new StringBuilder(input.Length);
        foreach (var rune in input.EnumerateRunes())
        {
            // Strip all Unicode format controls (zero-width, BiDi/LRM/RLM/ALM, soft hyphen,
            // tag characters, etc.), variation selectors, and the combining grapheme joiner.
            var value = rune.Value;
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format ||
                (value >= 0xFE00 && value <= 0xFE0F) ||
                (value >= 0xE0100 && value <= 0xE01EF) ||
                value == 0x034F)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString();
    }

    private static Dictionary<string, CanonicalStablecoinInfo> BuildStablecoinRegistry()
    {
        var entries = new CanonicalStablecoinInfo[]
        {
            // Ethereum Mainnet (1)
            new("1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "USDC", 6),
            new("1", "0xdac17f958d2ee523a2206206994597c13d831ec7", "USDT", 6),
            new("1", "0x6b175474e89094c44da98b954eedeac495271d0f", "DAI", 18),
            new("1", "0xdc035d45d973e3ec169d2276ddab16f1e407384f", "USDS", 18),
            new("1", "0x6c3ea9036406852006290770bedfcaba0e23a0e8", "PYUSD", 6),
            new("1", "0x1abaea1f7c830bd89acc67ec4af516284b1bc33c", "EURC", 6),
            // Ethereum Sepolia (11155111)
            new("11155111", "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238", "USDC", 6),
            new("11155111", "0x08210f9170f89ab7658f0b5e3ff39b0e03c594d4", "EURC", 6),
            // Base (8453) — primary x402 settlement rail
            new("8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "USDC", 6),
            new("8453", "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca", "USDbC", 6),
            new("8453", "0x50c5725949a6f0c72e6c4a641f24049a917db0cb", "DAI", 18),
            new("8453", "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42", "EURC", 6),
            // Base Sepolia (84532)
            new("84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e", "USDC", 6),
            new("84532", "0x808456652fdb597867f38412077a9182bf77359f", "EURC", 6),
            // Arbitrum One (42161) & Arbitrum Sepolia (421614)
            new("42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831", "USDC", 6),
            new("42161", "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8", "USDC.e", 6),
            new("42161", "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", "USDT", 6),
            new("42161", "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1", "DAI", 18),
            new("421614", "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d", "USDC", 6),
            // Optimism (10) & Optimism Sepolia (11155420)
            new("10", "0x0b2c639c533813f4aa9d7837caf62653d097ff85", "USDC", 6),
            new("10", "0x7f5c764cbc14f9669b88837ca1490cca17c31607", "USDC.e", 6),
            new("10", "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", "USDT", 6),
            new("11155420", "0x5fd84259d66cd46123540766be93dfe6d43130d7", "USDC", 6),
            // Polygon (137)
            new("137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", "USDC", 6),
            new("137", "0x2791bca1f2de4661ed88a30c99a7a9449aa84174", "USDC.e", 6),
            new("137", "0xc2132d05d31c914a87c6611c10748aeb04b58e8f", "USDT", 6),
            // Solana Mainnet & Devnet
            new("solana", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "USDC", 6),
            new("solana", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "USDT", 6),
            new("solana", "HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr", "EURC", 6),
            new("solana-devnet", "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU", "USDC", 6),
        };

        var dict = new Dictionary<string, CanonicalStablecoinInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in entries)
        {
            dict[$"{e.ChainId}:{e.ContractAddress}"] = e;
        }

        return dict;
    }

    private static Dictionary<string, CanonicalStablecoinInfo> BuildStablecoinAddressIndex()
    {
        var dict = new Dictionary<string, CanonicalStablecoinInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in CanonicalStablecoinsByKey.Values)
        {
            dict.TryAdd(e.ContractAddress, e);
        }

        return dict;
    }

    private static readonly string[] CalldataFieldNames = ["data", "calldata", "input"];
    private static readonly string[] AmountFieldNames =
    [
        "amount", "value", "maxAmountRequired", "max_amount_required", "amount_units", "lamports", "wei",
        "satoshis", "sats", "amountIn", "amount_in", "sellAmount", "sell_amount",
        "usdc_amount", "usdcAmount", "eth_amount", "ethAmount", "sol_amount", "solAmount",
    ];
    private static readonly string[] UsdAmountFieldNames = ["amount_usd", "usd_amount", "usd", "amountUsd"];

    private static readonly HashSet<string> NonPrimaryAmountBranchNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "fee", "fees", "gas", "tip", "tips", "routePlan", "route_plan",
        "priorityFee", "priority_fee", "platformFee", "platform_fee",
        "gasFee", "gas_fee", "networkFee", "network_fee",
    };

    private static readonly HashSet<string> LineItemsBranchNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "line_items", "lineItems",
    };

    private static bool IsEighteenDecimalStablecoinSymbol(string? tokenSymbol) =>
        string.Equals(tokenSymbol, "DAI", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(tokenSymbol, "USDS", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(tokenSymbol, "FRAX", StringComparison.OrdinalIgnoreCase);

    private static bool TryExtractFirstStringPropertyWithName(
        JsonElement root,
        out string? value,
        out string? matchedPropertyName,
        params string[] names) =>
        TryExtractFirstStringPropertyWithName(root, out value, out matchedPropertyName, 0, names);

    private static bool TryExtractFirstStringPropertyWithName(
        JsonElement root,
        out string? value,
        out string? matchedPropertyName,
        int depth,
        params string[] names)
    {
        value = null;
        matchedPropertyName = null;
        if (depth > 32) return false;

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                if (TryExtractFirstStringPropertyWithName(item, out value, out matchedPropertyName, depth + 1, names))
                {
                    return true;
                }
            }

            return false;
        }

        if (root.ValueKind != JsonValueKind.Object) return false;

        foreach (var prop in root.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase) &&
                    prop.Value.ValueKind == JsonValueKind.String)
                {
                    var s = prop.Value.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        value = s;
                        matchedPropertyName = prop.Name;
                        return true;
                    }
                }
            }
        }

        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                TryExtractFirstStringPropertyWithName(prop.Value, out value, out matchedPropertyName, depth + 1, names))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly string[] Web3CalldataServerTokens =
    [
        "eth", "evm", "web3", "wallet", "crypto", "blockchain", "rpc", "defi",
        "erc", "erc20", "erc721", "erc1155", "erc8183", "nft", "alchemy", "infura", "foundry", "cast", "anvil", "hardhat",
        "metamask", "coinbase", "safe", "uniswap", "aave", "base", "arbitrum", "polygon", "optimism",
    ];

    private static readonly string[] Web3CalldataFieldNames =
    [
        "chainId", "chain_id", "gas", "gasLimit", "gas_limit", "gasPrice", "gas_price",
        "maxFeePerGas", "maxPriorityFeePerGas", "nonce", "rpc_method",
        "token_address", "tokenAddress", "contract_address", "contractAddress",
        "spender", "wallet_address", "walletAddress", "verifyingContract",
    ];

    private static bool HasWeb3CalldataContext(JsonDocument? doc, string? serverId)
    {
        if (!string.IsNullOrWhiteSpace(serverId))
        {
            // PAY-2: Match strictly on token boundaries ([-_.:/]) so "base" never matches
            // "supabase"/"firebase"/"database" and "erc" never matches "vercel".
            var tokens = serverId.Split(['-', '_', '.', ':', '/', ' '], StringSplitOptions.RemoveEmptyEntries);
            foreach (var srvTok in tokens)
            {
                foreach (var tok in Web3CalldataServerTokens)
                {
                    if (string.Equals(srvTok, tok, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
        }

        if (doc is null) return false;
        return HasWeb3CalldataElement(doc.RootElement, 0);
    }

    private static bool HasWeb3CalldataElement(JsonElement element, int depth)
    {
        if (depth > 24) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, Web3CalldataFieldNames))
                {
                    return true;
                }

                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    var val = StripInvisibleChars(prop.Value.GetString() ?? string.Empty).Trim();
                    if (EvmAddressRegex.IsMatch(val))
                    {
                        return true;
                    }
                }
                else if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                         HasWeb3CalldataElement(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasWeb3CalldataElement(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static readonly string[] PaymentOrCurrencyIndicatorFieldNames =
    [
        "amount", "value", "currency", "usd", "amount_usd", "usd_amount", "amountUsd",
        "token", "symbol", "asset", "asset_symbol", "sats", "satoshis", "lamports", "wei",
        "usdc_amount", "usdcAmount", "eth_amount", "ethAmount", "sol_amount", "solAmount",
        "amountIn", "amount_in", "sellAmount", "sell_amount", "invoice", "bolt11", "payment_request",
        "payTo", "pay_to", "recipient", "to",
    ];

    private static bool HasPaymentOrCurrencyIndicator(JsonDocument? doc)
    {
        if (doc is null) return false;
        return HasPaymentOrCurrencyElement(doc.RootElement, 0);
    }

    private static bool HasPaymentOrCurrencyElement(JsonElement element, int depth)
    {
        if (depth > 24) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, PaymentOrCurrencyIndicatorFieldNames))
                {
                    // For generic "to" or "recipient", only count as payment indicator if it looks like a crypto address.
                    if (prop.Name.Equals("to", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("recipient", StringComparison.OrdinalIgnoreCase))
                    {
                        if (prop.Value.ValueKind == JsonValueKind.String &&
                            IsValidCryptoAddress(NormalizeAddress(prop.Value.GetString() ?? string.Empty)))
                        {
                            return true;
                        }
                    }
                    else
                    {
                        return true;
                    }
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    HasPaymentOrCurrencyElement(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasPaymentOrCurrencyElement(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool RequiresExplicitAmount(string normalizedTool, string normalizedMethod)
    {
        return RequiresExplicitAmountSingle(normalizedTool) || RequiresExplicitAmountSingle(normalizedMethod);
    }

    private static bool RequiresExplicitAmountSingle(string norm)
    {
        if (string.IsNullOrWhiteSpace(norm)) return false;
        if (StripeMinorUnitToolNames.Contains(norm)) return true;
        var tokens = norm.Split('_', StringSplitOptions.RemoveEmptyEntries);
        foreach (var tok in tokens)
        {
            if (tok is "transfer" or "pay" or "payment" or "swap" or "send" or "withdraw" or "deposit" or "payout" or "charge")
            {
                return true;
            }
        }

        return norm is "eth_sendtransaction" or "x402" or "l402";
    }

    private static bool TrySumLineItems(
        JsonElement root,
        out decimal total,
        out string? currency,
        out string? error)
    {
        total = 0m;
        currency = null;
        error = null;

        if (!TryFindLineItemsArray(root, out var itemsEl, 0))
        {
            return false;
        }

        var foundAnyItem = false;
        foreach (var item in itemsEl.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            foundAnyItem = true;

            string? rawUnit = null;
            if (!TryExtractFirstScalarProperty(item, out rawUnit, "unit_amount", "unitAmount", "amount", "price"))
            {
                error = "Blocked payment call with line_items[] entry missing an inspectable amount (fail-closed).";
                return true;
            }

            if (!TryParseNonNegativeDecimal(rawUnit!, out var unitVal))
            {
                error = $"Blocked payment call with invalid line_items[] amount '{MaskUntrustedValue(rawUnit)}' (fail-closed).";
                return true;
            }

            decimal qty = 1m;
            if (TryExtractFirstScalarProperty(item, out var rawQty, "quantity", "qty"))
            {
                if (!TryParseNonNegativeDecimal(rawQty!, out qty) || qty <= 0m)
                {
                    error = $"Blocked payment call with invalid line_items[] quantity '{MaskUntrustedValue(rawQty)}' (fail-closed).";
                    return true;
                }
            }

            if (string.IsNullOrWhiteSpace(currency) &&
                TryExtractFirstStringProperty(item, out var itemCurr, "currency"))
            {
                currency = StripInvisibleChars(itemCurr!).Trim();
            }

            try
            {
                total += checked(unitVal * qty);
            }
            catch (OverflowException)
            {
                error = "Blocked payment call with line_items[] total overflowing decimal range (fail-closed).";
                return true;
            }
        }

        return foundAnyItem;
    }

    private static bool TryFindLineItemsArray(JsonElement element, out JsonElement arrayEl, int depth)
    {
        arrayEl = default;
        if (depth > 16) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (LineItemsBranchNames.Contains(prop.Name) && prop.Value.ValueKind == JsonValueKind.Array)
                {
                    arrayEl = prop.Value;
                    return true;
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    TryFindLineItemsArray(prop.Value, out arrayEl, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (TryFindLineItemsArray(item, out arrayEl, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static readonly string[] Bolt11FieldNames =
    [
        "invoice", "bolt11", "payment_request", "paymentRequest", "payreq", "pr", "lightning_invoice", "lightningInvoice",
    ];

    private static bool TryExtractBolt11Sats(JsonElement root, out decimal sats)
    {
        sats = 0m;
        if (TryExtractFirstStringProperty(root, out var rawInvoice, Bolt11FieldNames) &&
            !string.IsNullOrWhiteSpace(rawInvoice) &&
            TryParseBolt11HrpSats(rawInvoice!, out sats))
        {
            return true;
        }

        return false;
    }

    private static bool TryParseBolt11HrpSats(string raw, out decimal sats)
    {
        sats = 0m;
        var s = StripInvisibleChars(raw).Trim().ToLowerInvariant();
        if (s.StartsWith("lightning:", StringComparison.Ordinal))
        {
            s = s["lightning:".Length..];
        }

        string? prefix = null;
        if (s.StartsWith("lnbcrt", StringComparison.Ordinal)) prefix = "lnbcrt";
        else if (s.StartsWith("lntbs", StringComparison.Ordinal)) prefix = "lntbs";
        else if (s.StartsWith("lnbc", StringComparison.Ordinal)) prefix = "lnbc";
        else if (s.StartsWith("lntb", StringComparison.Ordinal)) prefix = "lntb";
        if (prefix is null) return false;

        var sepIdx = s.LastIndexOf('1');
        if (sepIdx <= prefix.Length) return false;

        var amountSpec = s.Substring(prefix.Length, sepIdx - prefix.Length);
        if (amountSpec.Length == 0) return false; // amountless invoice

        var lastCh = amountSpec[^1];
        decimal multiplierToSats;
        string digitsPart;
        if (lastCh is 'm' or 'u' or 'n' or 'p')
        {
            digitsPart = amountSpec[..^1];
            multiplierToSats = lastCh switch
            {
                'm' => 100_000m,    // 0.001 BTC = 100,000 sats
                'u' => 100m,        // 0.000001 BTC = 100 sats
                'n' => 0.1m,        // 0.000000001 BTC = 0.1 sats
                'p' => 0.0001m,     // 0.000000000001 BTC = 0.0001 sats
                _ => 0m,
            };
        }
        else
        {
            digitsPart = amountSpec;
            multiplierToSats = 100_000_000m; // 1 BTC = 100,000,000 sats
        }

        if (!IsAsciiDigits(digitsPart)) return false;
        if (!decimal.TryParse(digitsPart, NumberStyles.None, CultureInfo.InvariantCulture, out var numericVal) || numericVal <= 0m)
        {
            return false;
        }

        try
        {
            sats = checked(numericVal * multiplierToSats);
            return sats > 0m;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private static bool TryReadAbiBytes(string bodyHex, BigInteger byteOffset, out string bytesHex)
    {
        bytesHex = string.Empty;
        long totalHexLen = bodyHex.Length;
        if (byteOffset < BigInteger.Zero || byteOffset > totalHexLen / 2) return false;
        var hexOffset = (long)byteOffset * 2L;
        if (hexOffset < 0 || totalHexLen - hexOffset < 64) return false;
        var lenWord = bodyHex.Substring((int)hexOffset, 64);
        if (!BigInteger.TryParse("0" + lenWord, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var byteLen) ||
            byteLen < BigInteger.Zero || byteLen > (totalHexLen - hexOffset - 64) / 2)
        {
            return false;
        }

        var dataHexLen = (long)byteLen * 2L;
        var dataStart = hexOffset + 64L;
        if (dataHexLen < 0 || totalHexLen - dataStart < dataHexLen) return false;
        bytesHex = bodyHex.Substring((int)dataStart, (int)dataHexLen);
        return true;
    }

    private static bool TryReadAbiAddressArrayFirst(string bodyHex, BigInteger byteOffset, out string firstAddress)
    {
        firstAddress = string.Empty;
        long totalHexLen = bodyHex.Length;
        if (byteOffset < BigInteger.Zero || byteOffset > totalHexLen / 2) return false;
        var hexOffset = (long)byteOffset * 2L;
        if (hexOffset < 0 || totalHexLen - hexOffset < 128) return false;
        var lenWord = bodyHex.Substring((int)hexOffset, 64);
        if (!BigInteger.TryParse("0" + lenWord, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var arrLen) ||
            arrLen < BigInteger.One)
        {
            return false;
        }

        var firstWord = bodyHex.Substring((int)(hexOffset + 64L), 64);
        firstAddress = "0x" + firstWord.Substring(24, 40).ToLowerInvariant();
        return true;
    }

    private static bool HasRawTransactionArgument(JsonElement element, int depth)
    {
        if (depth > 32)
        {
            return false;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (RawTransactionArgNames.Contains(property.Name) &&
                    property.Value.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(property.Value.GetString()))
                {
                    return true;
                }

                if (HasRawTransactionArgument(property.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasRawTransactionArgument(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool AreEquivalentAmountAndUsd(
        string rawAmount,
        string rawUsdAmount,
        CanonicalStablecoinInfo? stablecoin,
        string? tokenSymbol,
        bool isBaseUnitDefault)
    {
        if (!TryParseNonNegativeDecimal(rawUsdAmount, out var parsedUsd))
        {
            return false;
        }

        if (stablecoin is not null)
        {
            var treatAsBaseUnits = isBaseUnitDefault || rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
            return TryParseAmountWithDecimals(rawAmount, stablecoin.Decimals, treatAsBaseUnits, out var stableUsd) &&
                   stableUsd == parsedUsd;
        }

        if (!string.IsNullOrWhiteSpace(tokenSymbol) && KnownStablecoinSymbols.Contains(tokenSymbol))
        {
            var treatAsBaseUnits = isBaseUnitDefault || rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
            if (treatAsBaseUnits && IsEighteenDecimalStablecoinSymbol(tokenSymbol))
            {
                return false;
            }

            return TryParseAmountWithDecimals(rawAmount, 6, treatAsBaseUnits, out var symUsd) &&
                   symUsd == parsedUsd;
        }

        if (string.IsNullOrWhiteSpace(tokenSymbol) &&
            TryParseNonNegativeDecimal(rawAmount, out var parsedAmt))
        {
            return parsedAmt == parsedUsd;
        }

        return false;
    }

    private static readonly HashSet<string> SwapInputBranchNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "tokenIn", "token_in", "sellToken", "sell_token", "inputToken", "input_token", "fromToken", "from_token",
    };

    private static readonly HashSet<string> SwapOutputBranchNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "tokenOut", "token_out", "buyToken", "buy_token", "outputToken", "output_token", "toToken", "to_token",
    };

    private static bool TryFindPaymentFieldAmbiguity(JsonElement root, bool isErcEscrowContext, out string reason)
    {
        reason = string.Empty;
        if (HasNamedProperty(root, ["wei", "lamports"], 0) &&
            HasNamedProperty(root, ["amount", "value", "maxAmountRequired", "max_amount_required", "amount_units"], 0))
        {
            reason = "Blocked payment arguments combining explicit base-unit fields ('wei'/'lamports') with generic 'amount'/'value' fields (fail-closed).";
            return true;
        }

        if (HasNamedProperty(root, ["wei"], 0) && HasNamedProperty(root, ["lamports"], 0))
        {
            reason = "Blocked payment arguments combining both 'wei' and 'lamports' fields (fail-closed).";
            return true;
        }

        if (CollectConflictingStringValues(root, CalldataFieldNames, normalizeHex: true, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting calldata field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, AmountFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting amount field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, UsdAmountFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting USD amount field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, MppCapFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting Stripe MPP session cap field/array values (fail-closed).";
            return true;
        }

        if (isErcEscrowContext &&
            CollectConflictingScalarValues(root, EscrowBudgetAliasNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting ERC-8183 budget field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, EscrowExpiryAliasNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting expiry/TTL field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingNormalizedScalarValues(root, EscrowEvaluatorNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting evaluator field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingNormalizedScalarValues(root, EscrowProviderAddressNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting provider field/array values (fail-closed).";
            return true;
        }

        if (isErcEscrowContext &&
            CollectConflictingNormalizedScalarValues(root, EscrowHookNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting hook field/array values (fail-closed).";
            return true;
        }

        return false;
    }

    private static bool CollectConflictingStringValues(JsonElement element, string[] names, bool normalizeHex, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var raw = StripInvisibleChars(prop.Value.GetString() ?? string.Empty).Trim();
                            if (raw.Length > 0 && (!normalizeHex || HexDataRegex.IsMatch(raw)))
                            {
                                seen.Add(normalizeHex ? raw.ToLowerInvariant() : raw);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (CollectConflictingStringValues(prop.Value, names, normalizeHex, seen, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingStringValues(item, names, normalizeHex, seen, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool CollectConflictingScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            var hasSwapInputBranch = false;
            foreach (var probe in element.EnumerateObject())
            {
                if (SwapInputBranchNames.Contains(probe.Name))
                {
                    hasSwapInputBranch = true;
                    break;
                }
            }

            foreach (var prop in element.EnumerateObject())
            {
                if (NonPrimaryAmountBranchNames.Contains(prop.Name) ||
                    LineItemsBranchNames.Contains(prop.Name))
                {
                    continue;
                }

                if (hasSwapInputBranch && SwapOutputBranchNames.Contains(prop.Name))
                {
                    // Distinct swap output branch (e.g. tokenOut alongside tokenIn) is checked
                    // independently so input/output swap amounts do not collide as ambiguous fields.
                    if (CollectConflictingScalarValues(prop.Value, names, new HashSet<string>(StringComparer.Ordinal), depth + 1))
                    {
                        return true;
                    }

                    continue;
                }

                string? value = null;
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    value = prop.Value.GetString();
                }
                else if (prop.Value.ValueKind == JsonValueKind.Number)
                {
                    value = prop.Value.GetRawText();
                }

                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = StripInvisibleChars(value).Trim();
                            if (clean.Length > 0)
                            {
                                seen.Add(clean);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (CollectConflictingScalarValues(prop.Value, names, seen, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingScalarValues(item, names, seen, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool CollectConflictingNormalizedScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                string? value = null;
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    value = prop.Value.GetString();
                }
                else if (prop.Value.ValueKind == JsonValueKind.Number)
                {
                    value = prop.Value.GetRawText();
                }

                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = NormalizeAddress(value);
                            if (clean.Length > 0)
                            {
                                seen.Add(clean);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    CollectConflictingNormalizedScalarValues(prop.Value, names, seen, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingNormalizedScalarValues(item, names, seen, depth + 1)) return true;
            }
        }

        return false;
    }
}
