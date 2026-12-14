pragma solidity ^0.8.20;
contract Proxyish {
    address public owner;
    function initialize(address _owner) external {
        owner = _owner;
    }
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s) public view returns (bool) {
        return ecrecover(h, v, r, s) != address(0);
    }
    function raw() public pure returns (uint256 x) {
        assembly { x := 1 }
    }
}
