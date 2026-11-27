# PIN management

Checks PIN setup and changes and resident credential management using `fido2-manage` and its bundled `fido2-token2`. The VM deletes one of two credentials, checks the database for orphaned rows, and restarts the daemon. It then expects `NO_CREDENTIALS` for the deleted ID and verifies a signature from the surviving credential. The [NV token VM](../nv-token/README.md) separately exercises stock libfido2.
