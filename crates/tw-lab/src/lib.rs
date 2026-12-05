//! Attack simulations used to check that detections fire (`tracewarden lab`).
//!
//! Rules this crate must always follow:
//! - it only targets hosts listed in `lab.allowed_targets`, and refuses everything else;
//! - it simulates techniques (in the spirit of Atomic Red Team); it never ships real exploits
//!   or malicious payloads.
//!
//! Status: placeholder. Training mode arrives in phase P3 (`TW-LRN-003`).
