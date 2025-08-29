// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title chETH — ChainSource Wrapped Blended Yield Token
 * @notice
 *  - chETH is a yield-bearing, wrapped representation of ETH staked through the ChainSource platform. 
 *  - chETH is designed to bridge the benefits of on-chain liquidity with the performance, compliance, 
 *  - and risk management required by sovereign and institutional stakeholders.
 *  - chETH is is a programmable financial instrument that captures and reflects the blended yield 
 *  - generated through ChainSource’s infrastructure.
 * @version 1.0.0
 */

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/draft-ERC20Permit.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract chETH is ERC20, ERC20Permit, AccessControl, ReentrancyGuard {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    /*//////////////////////////////////////////////////////////////
                                ROLES
    //////////////////////////////////////////////////////////////*/
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant BURNER_ROLE = keccak256("BURNER_ROLE");
    bytes32 public constant YIELD_MANAGER_ROLE = keccak256("YIELD_MANAGER_ROLE");

    /*//////////////////////////////////////////////////////////////
                               STATE
    //////////////////////////////////////////////////////////////*/
    // exchangeRate: amount of wei (ETH) redeemable per 1 chETH, scaled by 1e18
    // e.g. exchangeRate == 1e18 means 1 chETH == 1 ETH
    uint256 public exchangeRate;

    // total underlying ETH (in wei) that this contract holds as backing
    uint256 public totalUnderlying;

    // Scale constant
    uint256 private constant SCALE = 1e18;

    // KYC allowlist mapping (on-chain): institution => allowed
    mapping(address => bool) public kycWhitelist;

    // Off-chain KYC signer (trusted oracle) address; signatures from this address are accepted
    address public kycSigner;

    // Used attestation nonces to prevent replay: keccak256(abi.encodePacked(account, nonce)) => used
    mapping(bytes32 => bool) public usedAttestation;

    /*//////////////////////////////////////////////////////////////
                                EVENTS
    //////////////////////////////////////////////////////////////*/
    event Minted(address indexed to, uint256 chAmount, uint256 ethAmount);
    event Redeemed(address indexed from, address indexed to, uint256 chAmount, uint256 ethAmount);
    event YieldAccrued(uint256 profit, uint256 newTotalUnderlying, uint256 newExchangeRate);
    event UnderlyingSynced(uint256 oldUnderlying, uint256 newUnderlying);

    event KYCWhitelistUpdated(address indexed account, bool allowed);
    event KYCSignerUpdated(address indexed oldSigner, address indexed newSigner);
    event AttestationUsed(address indexed account, uint256 indexed nonce);

    /*//////////////////////////////////////////////////////////////
                               ERRORS
    //////////////////////////////////////////////////////////////*/
    error ZeroAddress();
    error ZeroAmount();
    error InsufficientUnderlying();
    error InsufficientETHBalance();
    error ExchangeRateZero();
    error NotKYCed();
    error AttestationInvalid();
    error AttestationExpired();
    error AttestationAlreadyUsed();

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/
    constructor(string memory name_, string memory symbol_, address admin, address initialKYCSigner) ERC20(name_, symbol_) ERC20Permit(name_) {
        require(admin != address(0), "admin-zero");
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        // initial exchange rate = 1 ETH per chETH
        exchangeRate = SCALE;
        kycSigner = initialKYCSigner;
    }

    /*//////////////////////////////////////////////////////////////
                            PUBLIC / EXTERNAL API
    //////////////////////////////////////////////////////////////*/

    /// @notice Mint chETH to `to` representing `ethAmount` of underlying ETH.
    /// @dev The contract must already hold at least `ethAmount` extra ETH to back this mint.
    ///      Only addresses with MINTER_ROLE (e.g., auditor/custody) should call this after verification.
    ///      Recipient `to` must be on the on-chain whitelist; otherwise use `mintWithAttestation`.
    function mint(address to, uint256 ethAmount) external onlyRole(MINTER_ROLE) nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (ethAmount == 0) revert ZeroAmount();

        if (!kycWhitelist[to]) revert NotKYCed();

        // Ensure contract has the underlying available
        uint256 available = address(this).balance - totalUnderlying;
        if (available < ethAmount) revert InsufficientUnderlying();

        // chAmount = ethAmount * SCALE / exchangeRate
        if (exchangeRate == 0) revert ExchangeRateZero();
        uint256 chAmount = (ethAmount * SCALE) / exchangeRate;
        if (chAmount == 0) revert ZeroAmount();

        // Effects
        totalUnderlying += ethAmount;
        _mint(to, chAmount);
        emit Minted(to, chAmount, ethAmount);
    }

    /// @notice Mint with an off-chain KYC/KYB attestation signed by the trusted kycSigner.
    /// @param to recipient address
    /// @param ethAmount amount of ETH (wei) backing to be minted
    /// @param validUntil unix timestamp after which the attestation is invalid
    /// @param nonce unique nonce for the attestation
    /// @param signature signature produced by kycSigner over the attestation
    function mintWithAttestation(
        address to,
        uint256 ethAmount,
        uint256 validUntil,
        uint256 nonce,
        bytes calldata signature
    ) external onlyRole(MINTER_ROLE) nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (ethAmount == 0) revert ZeroAmount();
        if (block.timestamp > validUntil) revert AttestationExpired();

        // Verify attestation
        bytes32 attHash = keccak256(abi.encodePacked(address(this), to, ethAmount, validUntil, nonce));
        bytes32 ethSigned = attHash.toEthSignedMessageHash();
        address signer = ethSigned.recover(signature);
        if (signer != kycSigner) revert AttestationInvalid();

        bytes32 attKey = keccak256(abi.encodePacked(to, nonce));
        if (usedAttestation[attKey]) revert AttestationAlreadyUsed();
        usedAttestation[attKey] = true;
        emit AttestationUsed(to, nonce);

        // Ensure contract has the underlying available
        uint256 available = address(this).balance - totalUnderlying;
        if (available < ethAmount) revert InsufficientUnderlying();

        if (exchangeRate == 0) revert ExchangeRateZero();
        uint256 chAmount = (ethAmount * SCALE) / exchangeRate;
        if (chAmount == 0) revert ZeroAmount();

        totalUnderlying += ethAmount;
        _mint(to, chAmount);
        emit Minted(to, chAmount, ethAmount);
    }

    /// @notice Redeem `chAmount` for ETH to `to`. Only BURNER_ROLE (e.g., withdrawal-audit contract)
    ///         should call this after withdrawal is authorized. Recipient `to` requires KYC/KYB.
    function redeem(address payable to, uint256 chAmount) external onlyRole(BURNER_ROLE) nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (chAmount == 0) revert ZeroAmount();
        if (exchangeRate == 0) revert ExchangeRateZero();

        if (!kycWhitelist[to]) revert NotKYCed();

        uint256 ethAmount = (chAmount * exchangeRate) / SCALE;
        if (ethAmount == 0) revert ZeroAmount();
        if (address(this).balance < ethAmount) revert InsufficientETHBalance();

        // Effects
        _burn(msg.sender, chAmount);
        totalUnderlying -= ethAmount;

        // Interaction
        (bool ok, ) = to.call{value: ethAmount}("");
        require(ok, "ETH_TRANSFER_FAILED");

        emit Redeemed(msg.sender, to, chAmount, ethAmount);
    }

    /// @notice Convenience: burn `chAmount` from `from` and redeem to `to`.
    /// @dev Only callable by BURNER_ROLE. `from` must have approved this contract or burner to spend chAmount.
    function redeemFrom(address from, address payable to, uint256 chAmount) external onlyRole(BURNER_ROLE) nonReentrant {
        if (from == address(0) || to == address(0)) revert ZeroAddress();
        if (chAmount == 0) revert ZeroAmount();
        if (exchangeRate == 0) revert ExchangeRateZero();

        if (!kycWhitelist[to]) revert NotKYCed();

        uint256 ethAmount = (chAmount * exchangeRate) / SCALE;
        if (ethAmount == 0) revert ZeroAmount();
        if (address(this).balance < ethAmount) revert InsufficientETHBalance();

        // Effects
        _spendAllowance(from, msg.sender, chAmount);
        _burn(from, chAmount);
        totalUnderlying -= ethAmount;

        // Interaction
        (bool ok, ) = to.call{value: ethAmount}("");
        require(ok, "ETH_TRANSFER_FAILED");

        emit Redeemed(from, to, chAmount, ethAmount);
    }

    /*//////////////////////////////////////////////////////////////
                         YIELD & ACCOUNTING CONTROLS
    //////////////////////////////////////////////////////////////*/

    /// @notice Accrue yield by reporting `profit` (wei). This increases the contract's
    ///         backing and updates `exchangeRate` accordingly.
    /// @dev Caller must transfer `profit` wei to this contract *before* calling, or profit must
    ///      already exist in the contract balance as available (address(this).balance - totalUnderlying).
    function accrueYield(uint256 profit) external onlyRole(YIELD_MANAGER_ROLE) {
        if (profit == 0) revert ZeroAmount();

        uint256 available = address(this).balance - totalUnderlying;
        if (available < profit) revert InsufficientUnderlying();

        // Increase underlying by profit
        totalUnderlying += profit;

        // Recompute exchange rate: exchangeRate = totalUnderlying * SCALE / totalSupply
        // If no supply (no chETH holders) keep exchangeRate at SCALE.
        if (totalSupply() > 0) {
            exchangeRate = (totalUnderlying * SCALE) / totalSupply();
        } else {
            exchangeRate = SCALE;
        }

        emit YieldAccrued(profit, totalUnderlying, exchangeRate);
    }

    /// @notice Sync totalUnderlying with contract ETH balance in case of direct transfers or custodial adjustments.
    /// @dev Only YIELD_MANAGER_ROLE should call this after ensuring off-chain reconciliations.
    function syncUnderlying() external onlyRole(YIELD_MANAGER_ROLE) {
        uint256 old = totalUnderlying;
        uint256 newUnderlying = address(this).balance;
        totalUnderlying = newUnderlying;

        if (totalSupply() > 0) {
            exchangeRate = (totalUnderlying * SCALE) / totalSupply();
        } else {
            exchangeRate = SCALE;
        }

        emit UnderlyingSynced(old, newUnderlying);
    }

    /*//////////////////////////////////////////////////////////////
                             VIEW HELPERS
    //////////////////////////////////////////////////////////////*/

    /// @notice Convert chETH amount to equivalent ETH (wei) using current exchangeRate.
    function chToEth(uint256 chAmount) public view returns (uint256) {
        return (chAmount * exchangeRate) / SCALE;
    }

    /// @notice Convert ETH (wei) amount to chETH using current exchangeRate. Rounded down.
    function ethToCh(uint256 ethAmount) public view returns (uint256) {
        if (exchangeRate == 0) return 0;
        return (ethAmount * SCALE) / exchangeRate;
    }

    /*//////////////////////////////////////////////////////////////
                            RECEIVE / FALLBACK
    //////////////////////////////////////////////////////////////*/

    /// @notice Accept ETH — custodial flows should send ETH here before calling mint/accrueYield.
    receive() external payable {}
    fallback() external payable {}

    /*//////////////////////////////////////////////////////////////
                          KYC / KYB MANAGEMENT
    //////////////////////////////////////////////////////////////*/

    /// @notice Set the on-chain KYC whitelist flag for an account. Only admin.
    function setKYCWhitelist(address account, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (account == address(0)) revert ZeroAddress();
        kycWhitelist[account] = allowed;
        emit KYCWhitelistUpdated(account, allowed);
    }

    /// @notice Bulk set whitelist (useful for onboarding many institutional accounts).
    function bulkSetKYCWhitelist(address[] calldata accounts, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        for (uint256 i = 0; i < accounts.length; ++i) {
            address acc = accounts[i];
            if (acc == address(0)) continue;
            kycWhitelist[acc] = allowed;
            emit KYCWhitelistUpdated(acc, allowed);
        }
    }

    /// @notice Set the trusted off-chain KYC signer address. Only admin.
    function setKYCSigner(address newSigner) external onlyRole(DEFAULT_ADMIN_ROLE) {
        address old = kycSigner;
        kycSigner = newSigner;
        emit KYCSignerUpdated(old, newSigner);
    }

    /// @notice Check whether an attestation (to, nonce) was used
    function isAttestationUsed(address to, uint256 nonce) external view returns (bool) {
        return usedAttestation[keccak256(abi.encodePacked(to, nonce))];
    }

    /*//////////////////////////////////////////////////////////////
                          ADMIN / ROLE MANAGEMENT
    //////////////////////////////////////////////////////////////*/

    /// @notice Grant role; only admin can call (DEFAULT_ADMIN_ROLE).
    function grantRole(bytes32 role, address account) public override onlyRole(getRoleAdmin(role)) {
        super.grantRole(role, account);
    }

    /// @notice Revoke role; only admin can call.
    function revokeRole(bytes32 role, address account) public override onlyRole(getRoleAdmin(role)) {
        super.revokeRole(role, account);
    }

    /*//////////////////////////////////////////////////////////////
                             ERC20 OVERRIDES
    //////////////////////////////////////////////////////////////*/
    // OpenZeppelin ERC20Permit and ERC20 provide standard implementations used here.

    /*//////////////////////////////////////////////////////////////
                              NOTES FOR AUDIT
    //////////////////////////////////////////////////////////////*/
    /*
      - KYC gating: mint() requires `to` to be on-chain whitelisted. Alternatively, mintWithAttestation
        allows the MINTER_ROLE to mint to a recipient who presents a valid off-chain attestation signed
        by `kycSigner` (attestation includes contract address, recipient, ethAmount, validUntil, nonce).
      - Attestation replay protection: nonces are recorded via keccak(to, nonce) and cannot be reused.
      - Attestation expiry: the attestation must be used before `validUntil` timestamp.
      - Note: attestation verification uses ECDSA.recover on an Ethereum signed message hash created from
        the attestation fields. For maximum compatibility, ensure the KYC signer signs the same packed
        message format (contract, recipient, ethAmount, validUntil, nonce) and uses `eth_sign`/personal_sign
        semantics or produce the EIP-191 prefixed message.
    */
}
