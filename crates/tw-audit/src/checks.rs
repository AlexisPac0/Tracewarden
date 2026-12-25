//! Every check of Linux, one module per feature of the catalogue.

pub(crate) mod accounts;
mod files;
mod kernel;
mod network;
mod protections;
mod ssh;

use crate::check::{Check, failed_if, some_of};
use crate::{Finding, Machine};

/// Makes every check, in a fixed order.
pub(crate) fn all(machine: &Machine) -> Vec<Finding> {
    [
        kernel::check,
        ssh::check,
        accounts::check,
        files::check,
        network::check,
        protections::check,
    ]
    .iter()
    .flat_map(|check| check(machine))
    .collect()
}
