pragma solidity ^0.8.20;
contract Good {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "auth"); _; }
    constructor() { owner = msg.sender; }
    function sweep(address payable to) public onlyOwner {
        (bool ok, ) = to.call{value: 1 ether}("");
        require(ok, "send failed");
    }
}
