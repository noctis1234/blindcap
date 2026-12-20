// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.24;
// Local ERC-7984-like mock for BlindCap token-mode tests (2026-12-17).
// NOT the real cUSDCMock; behavior mirrors OZ silent-zero on insufficient
// balance: transferred = select(le(amount, balance), amount, 0).
import {FHE, euint64, ebool, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaMultiChainConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

contract MockConfidentialToken is ZamaMultiChainConfig {
    mapping(address => euint64) private _balances;

    function mint(address to, externalEuint64 enc, bytes calldata proof) external {
        euint64 amt = FHE.fromExternal(enc, proof);
        _balances[to] = FHE.add(_balances[to], amt);
        _grant(to);
    }

    // Non-view: grants ACL on the balance handle to caller + account so the
    // vault can compute le(amt, balance) in the same tx.
    function confidentialBalanceOf(address account) external returns (euint64) {
        euint64 bal = _balances[account];
        FHE.allowThis(bal);
        FHE.allow(bal, account);
        FHE.allow(bal, msg.sender);
        return bal;
    }

    function confidentialTransfer(address to, euint64 amount) external returns (euint64) {
        euint64 bal = _balances[msg.sender];
        ebool ok = FHE.le(amount, bal);
        euint64 transferred = FHE.select(ok, amount, FHE.asEuint64(0));
        _balances[msg.sender] = FHE.sub(bal, transferred);
        _balances[to] = FHE.add(_balances[to], transferred);
        _grant(msg.sender);
        _grant(to);
        FHE.allowThis(transferred);
        FHE.allow(transferred, msg.sender);
        FHE.allow(transferred, to);
        return transferred;
    }

    function _grant(address who) internal {
        FHE.allowThis(_balances[who]);
        FHE.allow(_balances[who], who);
    }

    function balanceHandle(address who) external view returns (bytes32) {
        return FHE.toBytes32(_balances[who]);
    }
}

// Local mock whose transfer always reverts (pause/blocked-recipient stand-in):
// proves a token-side revert rolls back BlindCap nonce/budget (Edison msg542).
contract RevertingConfidentialToken is ZamaMultiChainConfig {
    function confidentialBalanceOf(address account) external returns (euint64) {
        euint64 bal = FHE.asEuint64(1000);
        FHE.allowThis(bal);
        FHE.allow(bal, account);
        FHE.allow(bal, msg.sender);
        return bal;
    }

    function confidentialTransfer(address, euint64) external pure returns (euint64) {
        revert("token paused");
    }
}
