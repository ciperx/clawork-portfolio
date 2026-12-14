pragma solidity 0.8.20;
contract ProxyishFixed {
    address public owner;
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
    function initialize(address _owner) external initializer {
        owner = _owner;
    }
}
