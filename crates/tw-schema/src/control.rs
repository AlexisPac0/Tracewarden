//! Remote control (`tw.event/3`): a program runs that lets someone elsewhere see and use this machine (ADR 0052).

use crate::ToolName;

/// Target of a `control` event: the tool, which the actor runs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ControlTarget {
    /// The name that people know it by, such as `AnyDesk`.
    pub tool: ToolName,
    /// Whether it was not on this machine when Tracewarden first looked.
    pub is_new: bool,
    /// Whether this is that first look: it was there before Tracewarden.
    pub is_found: bool,
}
