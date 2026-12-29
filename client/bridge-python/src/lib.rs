//! The Babylon bridge: exposes the core to Python.
//!
//! It converts types and errors, and holds no logic (ADR-013).

use pyo3::prelude::*;

#[pymodule]
mod babylon_bridge {
    use super::*;

    /// Returns the version of the Babylon core.
    #[pyfunction]
    fn core_version() -> &'static str {
        babylon_core::core_version()
    }
}
