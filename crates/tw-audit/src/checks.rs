//! Every check, one module per feature of the catalogue.

mod kernel;

use crate::{Finding, Machine};

/// Makes every check, in a fixed order.
pub(crate) fn all(machine: &Machine) -> Vec<Finding> {
    kernel::check(machine)
}
