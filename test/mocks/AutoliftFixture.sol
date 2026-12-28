// SPDX-License-UNLICENSED
pragma solidity ^0.8.13;

import {Store} from "../../src/Store.sol";
import {Cell} from "../../src/Cell.sol";
import {StoreProxy} from "../../src/StoreProxy.sol";
import {AutoliftBeacon} from "../../src/AutoliftBeacon.sol";

/// G-6 test fixture: deploy the autolift MultiBeacon set and a StoreProxy at it.
library AutoliftFixture {
    function newStore(address owner) internal returns (Store store) {
        AutoliftBeacon ab = new AutoliftBeacon(owner, address(new Store()), address(new Cell()));
        store = Store(payable(address(new StoreProxy(address(ab.beacon()), owner))));
    }
}
