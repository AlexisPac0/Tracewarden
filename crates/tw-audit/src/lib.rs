//! On-demand security checks behind `tracewarden audit` and `tracewarden hunt`.
//!
//! Each check reads the system, never changes it, and returns a finding with a severity,
//! an explanation and the fix. The findings add up to a security score out of 100.
//!
//! Status: placeholder. The first 20 checks arrive in phase P1 (`TW-AUD-001`).
