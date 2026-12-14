pragma solidity 0.8.20;
contract EcBad {
    function who(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
