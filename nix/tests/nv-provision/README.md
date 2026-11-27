# NV provisioning

Checks that the daemon exposes neither HID nor D-Bus until the selected TPM NV index and its database are provisioned. The VM verifies that provisioning is explicit, refuses existing resources and lock contention, and does not create a default store as a fallback. A provisioned installation serves GetInfo and management requests; a missing database or a missing or incompatible index prevents startup.
