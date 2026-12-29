import babylon_bridge


def test_python_reads_the_version_of_the_core() -> None:
    assert babylon_bridge.core_version() == "0.1.0"
