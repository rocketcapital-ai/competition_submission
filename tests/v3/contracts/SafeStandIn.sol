// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// A stand-in for a Safe, for the SDK's local-chain tests only: it is not a Safe. It has the views
/// the SDK reads (getOwners, getModulesPaginated, and the guard slots of Safe 1.5.0), a nonce the
/// SDK does not read, and no threshold. Any owner may make it call another contract, which uses up one nonce, as a Safe
/// transaction does. Built with solc 0.8.38 into ../vectors/safe-stand-in.json.
contract SafeStandIn {
    address[] private owners;
    address[] private modules;
    uint256 public nonce;

    constructor(address[] memory owners_) {
        owners = owners_;
    }

    modifier onlyOwner() {
        bool found;
        for (uint256 i = 0; i < owners.length; i++) {
            if (owners[i] == msg.sender) found = true;
        }
        require(found, "not an owner");
        nonce++;
        _;
    }

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function getModulesPaginated(address, uint256) external view returns (address[] memory, address) {
        return (modules, address(1));
    }

    function exec(address to, bytes calldata data) external onlyOwner {
        (bool ok, bytes memory answer) = to.call(data);
        if (!ok) {
            assembly {
                revert(add(answer, 32), mload(answer))
            }
        }
    }

    function addOwner(address owner) external onlyOwner {
        owners.push(owner);
    }

    function enableModule(address module) external onlyOwner {
        modules.push(module);
    }

    function setGuard(address guard) external onlyOwner {
        bytes32 slot = keccak256("guard_manager.guard.address");
        assembly {
            sstore(slot, guard)
        }
    }
}
