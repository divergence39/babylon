//! The Babylon core: the client logic shared by every interface.
//!
//! It performs no input or output and knows nothing of Python (ADR-013).

/// Returns the version of the Babylon core.
pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_version_is_the_version_of_the_crate() {
        assert_eq!(core_version(), "0.1.0");
    }
}
