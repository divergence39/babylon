"""Salt generator for the auth module."""

from babylon.auth.application.ports import IFakeSaltGenerator


class FakeSaltGenerator(IFakeSaltGenerator):
    """Fake salt generator for testing purposes."""

    def generate_fallback_salt(self, username_hash: str) -> str:
        """Generate a fake salt."""
        return f"fake_salt_{username_hash}"
