pragma solidity ^0.7.6;
contract Bad {
    address owner;
    constructor() { owner = tx.origin; }
    function sweep(address payable to) public {
        require(tx.origin == owner, "auth");
        to.call{value: 1 ether}("");
    }
    function run(address target) public {
        target.delegatecall("");
        selfdestruct(payable(msg.sender));
    }
}
