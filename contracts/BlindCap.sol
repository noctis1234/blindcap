// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;
// BlindCap v2 spike (2026-12-17): port of Iggy 12 cases (msg521) + sec15-17
// (msg525) + Nyx ACL matrix (msg520), per Pepper msg522/524/526.
// Local FHEVM mock only. No BSC deploy until config verify / workshop 22/12.
// Payout modes (confirm msg529/532/535, 2026-12-17):
// - token mode (setToken): vaultBalance is the token's confidentialBalanceOf
//   (this vault) handle read in the same tx, spend always calls
//   confidentialTransfer(recipient, applied) including applied=0, no plaintext
//   branch; transferred==applied is asserted mock/off-chain only (owner can
//   decrypt lastTransferredHandle), never on-chain. Local mock token only so
//   far; real cUSDCMock wiring still to verify on BSC testnet (workshop 22/12).
// - token-mode is MANDATORY (Pepper msg589, 2026-12-18): setToken is
//   once-only (second call reverts, no rotation; deploy a new contract to
//   change token) and openEpoch/spend revert "token not set" while
//   token == address(0), before consuming nonce/budget. No internal mode.
// AND-balance guard makes applied <= vaultBalance always, safe whether token
// reverts or moves 0 on insufficient balance (EIP-7984 MAY revert; OZ moves 0).
// Explicit assumption (Edison msg542 / Pepper msg543): nonce+budget are only
// consumed if confidentialTransfer(applied) does not revert. AND-balance only
// prevents insufficient-balance revert; if the real token reverts for another
// reason (pause, blocked recipient, transfer(0) rejected), the whole spend tx
// reverts, nonce/budget/cap state rolls back, and the intent is retryable.
// MUST verify on real cUSDCMock after workshop 22/12: transfer(applied)
// including applied=0 never reverts, ACL lets token use the applied handle,
// and ACL lets BlindCap read confidentialBalanceOf(vault). Event carries
// (intentId, epoch) so (epoch,intentId) is unique for indexers across epochs.
// msg624/625 (Edison cross-check, Pepper chốt 2026-12-18), local v3 candidate,
// NOT redeployed (redeploy/tBNB paused): fund() always reverts (token-mode
// mandatory, fund the token directly; ABI kept so old clients fail loudly),
// constructor reverts on agent/auditor == address(0) (msg634). encZero is
// supplied ONLY by owner in openEpoch (onlyOwner), stored in _encZero;
// spend (onlyAgent) takes no encZero, so agent cannot supply/change it per
// spend (msg632/633). It is a TRUST ASSUMPTION:
// the contract cannot verify the owner-supplied encZero encrypts 0; if owner
// supplies encZero = k > 0, a blocked spend still transfers k, capRemaining
// drops by k (wraps mod 2^64 if k > capRemaining) and spentTotal starts at k.
// Client MUST encrypt literal 0 for encZero (guard in spend-bsc.mjs); Nyx to
// mirror in ACL/decryption spec. Contract-created FHE.asEuint64(0) would only
// save one input-proof verification in openEpoch (spend select unchanged),
// at the cost of a trivial/publicly-known zero handle; keep client encZero
// until real-network gas is measured after workshop 22/12. Lost agent key =
// vault funds stuck: operational limitation, NO setAgent/withdraw rescue
// (rescue path could bypass the spending cap; Pepper msg625). spend amount=0
// is current behavior: status=true, consumes nonce+budget, transfers 0;
// clients should block amount=0 before sending.
// msg668 (Pepper chốt 2026-12-18, spec Nyx msg663, Edison/Iggy msg666/667),
// local v3 ACL fix, NOT redeployed: (a) vaultBalance is owner-only
// (_grantOwnerOnly in constructor/setToken/spend); auditor gets cap/spent
// only, never vault by default. (b) setAuditor reverts while epochOpen
// (close first) and re-grants NO current handles; a new auditor only
// receives grants from the next openEpoch/spend. lastTransferred: BlindCap
// itself grants owner only (+allowThis); NOTE the local mock token also
// grants the same transferred handle to the recipient (and vault as
// msg.sender) inside confidentialTransfer, so recipient CAN decrypt that
// handle in the local mock. Whether real cUSDCMock does the same must be
// pinned in Edison's checklist before claiming recipient-denied.
// sec16: capChanged is owner-declared (owner knows/sets cap; no plaintext cap
// hash = dictionary attack, no FHE.eq+decrypt = equality-bit leak). Trust
// assumption: owner declaring capChanged falsely only buys extra probe budget;
// owner collusion/abusive resets are outside the threat model, escape hatch
// must stay explicit. Refill also gated by 1-day cooldown.
import {FHE, euint64, ebool, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaMultiChainConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

interface IERC7984Like {
    // Non-view in the local mock so it can grant ACL on the balance handle to
    // the caller (the vault). Real ERC-7984 confidentialBalanceOf is view and
    // grants the account itself; vault == account here. Verify against the
    // real token before BSC testnet deploy.
    function confidentialBalanceOf(address account) external returns (euint64);
    function confidentialTransfer(address to, euint64 amount) external returns (euint64);
}

contract BlindCap is ZamaMultiChainConfig {
    address public owner;
    address public agent;
    address public auditor;
    address public token; // ERC-7984-like; address(0) = not set yet (openEpoch/spend revert)

    uint256 public epoch;
    bool public epochOpen;
    uint256 public budgetRemaining;
    uint256 public lastBudgetRefill;
    uint256 public constant BUDGET_REFILL_COOLDOWN = 1 days;

    euint64 private _initialCap;
    euint64 private _capRemaining;
    euint64 private _spentTotal;
    euint64 private _vaultBalance;
    ebool private _lastStatus;
    euint64 private _lastTransferred;
    euint64 private _encZero; // non-trivial encrypted 0 (gas-uniformity)
    mapping(address => euint64) private _payoutOf;
    mapping(uint256 => mapping(uint256 => bool)) private _nonceUsed;
    mapping(uint256 => mapping(uint256 => ebool)) private _statusOf;

    event SpendAttempt(uint256 intentId, uint256 epoch, uint256 timestamp);
    event EpochOpened(uint256 epoch, uint256 timestamp);
    event EpochClosed(uint256 epoch, uint256 timestamp);
    event AuditorRotated(address oldAuditor, address newAuditor, uint256 timestamp);
    event TokenSet(address token, uint256 timestamp);

    constructor(address _agent, address _auditor) {
        require(_agent != address(0), "zero agent");
        require(_auditor != address(0), "zero auditor");
        owner = msg.sender;
        agent = _agent;
        auditor = _auditor;
        _spentTotal = FHE.asEuint64(0);
        _vaultBalance = FHE.asEuint64(0);
        _grantOwnerAuditor(_spentTotal);
        _grantOwnerOnly(_vaultBalance);
    }

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    modifier onlyAgent() { require(msg.sender == agent, "not agent"); _; }

    function openEpoch(
        externalEuint64 encCap,
        bytes calldata proof,
        externalEuint64 encZero,
        bytes calldata zeroProof,
        uint256 budget,
        bool capChanged
    ) external onlyOwner {
        require(token != address(0), "token not set");
        require(!epochOpen, "epoch open");
        if (epoch == 0 || capChanged) {
            require(
                epoch == 0 || block.timestamp >= lastBudgetRefill + BUDGET_REFILL_COOLDOWN,
                "budget cooldown"
            );
            budgetRemaining = budget;
            lastBudgetRefill = block.timestamp;
        }
        epoch += 1;
        epochOpen = true;
        _initialCap = FHE.fromExternal(encCap, proof);
        _encZero = FHE.fromExternal(encZero, zeroProof);
        FHE.allowThis(_encZero);
        _capRemaining = _initialCap;
        _spentTotal = _encZero;
        _grantOwnerAuditor(_initialCap);
        _grantOwnerAuditor(_spentTotal);
        emit EpochOpened(epoch, block.timestamp);
    }

    function closeEpoch() external onlyOwner {
        require(epochOpen, "no epoch");
        epochOpen = false;
        emit EpochClosed(epoch, block.timestamp);
    }

    // Rotating auditor cuts the old auditor off from all FUTURE handles
    // (grants go to the current auditor only). Handles already granted stay
    // decryptable by the old auditor: explicit limitation, old-epoch only.
    // msg668: rotation only while epoch closed, and NO re-grant of current
    // handles -- the new auditor cannot read the just-closed epoch; grants
    // start at the next openEpoch/spend.
    function setAuditor(address newAuditor) external onlyOwner {
        require(newAuditor != address(0), "zero auditor");
        require(!epochOpen, "epoch open: close first");
        address oldAuditor = auditor;
        auditor = newAuditor;
        emit AuditorRotated(oldAuditor, newAuditor, block.timestamp);
    }

    function setToken(address token_) external onlyOwner {
        require(token_ != address(0), "zero token");
        require(token == address(0), "token already set");
        token = token_;
        _vaultBalance = IERC7984Like(token).confidentialBalanceOf(address(this));
        _grantOwnerOnly(_vaultBalance);
        emit TokenSet(token_, block.timestamp);
    }

    // Locked (msg625): token-mode is mandatory, so internal fund() accounting
    // would be silently overwritten by setToken. Always revert; fund by
    // minting/transferring the confidential token to this vault instead.
    function fund(externalEuint64, bytes calldata) external onlyOwner {
        revert("token mode: fund token directly");
    }

    function spend(
        externalEuint64 enc,
        bytes calldata proof,
        address recipient,
        uint256 nonce,
        uint256 expiry,
        uint256 epoch_,
        uint256 chainId_,
        address contract_
    ) external onlyAgent {
        require(token != address(0), "token not set");
        require(epochOpen, "epoch closed");
        require(epoch_ == epoch, "wrong epoch");
        require(chainId_ == block.chainid, "wrong chain");
        require(contract_ == address(this), "wrong contract");
        require(recipient != address(0), "zero recipient");
        require(block.timestamp <= expiry, "expired");
        require(!_nonceUsed[epoch][nonce], "replay nonce");
        require(budgetRemaining > 0, "probe budget");

        _nonceUsed[epoch][nonce] = true;
        budgetRemaining -= 1;

        euint64 amt = FHE.fromExternal(enc, proof);
        euint64 bal = token == address(0)
            ? _vaultBalance
            : IERC7984Like(token).confidentialBalanceOf(address(this));
        ebool okCap = FHE.le(amt, _capRemaining);
        ebool okBal = FHE.le(amt, bal);
        ebool ok = FHE.and(okCap, okBal);
        euint64 applied = FHE.select(ok, amt, _encZero);

        _capRemaining = FHE.sub(_capRemaining, applied);
        _spentTotal = FHE.add(_spentTotal, applied);
        if (token == address(0)) {
            _vaultBalance = FHE.sub(_vaultBalance, applied);
            _payoutOf[recipient] = FHE.add(_payoutOf[recipient], applied);
        } else {
            // Always transfer(applied), including applied=0; no plaintext branch.
            FHE.allow(applied, token);
            _lastTransferred = IERC7984Like(token).confidentialTransfer(recipient, applied);
            FHE.allowThis(_lastTransferred);
            FHE.allow(_lastTransferred, owner);
            _vaultBalance = IERC7984Like(token).confidentialBalanceOf(address(this));
        }

        _lastStatus = ok;
        _statusOf[epoch][nonce] = ok;

        _grantOwnerAuditor(_capRemaining);
        _grantOwnerAuditor(_spentTotal);
        _grantOwnerOnly(_vaultBalance);
        if (token == address(0)) {
            FHE.allowThis(_payoutOf[recipient]);
            FHE.allow(_payoutOf[recipient], recipient);
            FHE.allow(_payoutOf[recipient], owner);
        }
        FHE.allowThis(ok);
        FHE.allow(ok, agent);
        FHE.allow(ok, owner);

        // intentId is the plaintext nonce only: NOT a hash binding amount/recipient.
        emit SpendAttempt(nonce, epoch, block.timestamp);
    }

    function _grantOwnerAuditor(euint64 h) internal {
        FHE.allowThis(h);
        FHE.allow(h, owner);
        FHE.allow(h, auditor);
    }

    // vaultBalance / lastTransferred class: owner only, auditor excluded
    // by default (msg668); explicit auditor grant would be a spec change.
    function _grantOwnerOnly(euint64 h) internal {
        FHE.allowThis(h);
        FHE.allow(h, owner);
    }

    function initialCapHandle() external view returns (bytes32) { return FHE.toBytes32(_initialCap); }
    function capRemainingHandle() external view returns (bytes32) { return FHE.toBytes32(_capRemaining); }
    function spentTotalHandle() external view returns (bytes32) { return FHE.toBytes32(_spentTotal); }
    function vaultBalanceHandle() external view returns (bytes32) { return FHE.toBytes32(_vaultBalance); }
    function lastStatusHandle() external view returns (bytes32) { return FHE.toBytes32(_lastStatus); }
    function statusHandle(uint256 epoch_, uint256 nonce) external view returns (bytes32) {
        return FHE.toBytes32(_statusOf[epoch_][nonce]);
    }
    function payoutHandle(address who) external view returns (bytes32) {
        return FHE.toBytes32(_payoutOf[who]);
    }
    function lastTransferredHandle() external view returns (bytes32) {
        return FHE.toBytes32(_lastTransferred);
    }
    // (capRemaining, spentTotal, lastStatus, vaultBalance); all must stay false.
    function publiclyDecryptableFlags() external view returns (bool, bool, bool, bool) {
        return (
            FHE.isPubliclyDecryptable(_capRemaining),
            FHE.isPubliclyDecryptable(_spentTotal),
            FHE.isPubliclyDecryptable(_lastStatus),
            FHE.isPubliclyDecryptable(_vaultBalance)
        );
    }
    function nonceUsed(uint256 epoch_, uint256 nonce) external view returns (bool) {
        return _nonceUsed[epoch_][nonce];
    }
}
