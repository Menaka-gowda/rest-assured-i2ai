"""MockBank test fixture package.

Public names are loaded lazily so that ``python -m mockbank.server`` does not
import ``mockbank.server`` twice (which triggers a runpy RuntimeWarning).
"""

__all__ = ["run_mock_server", "MockBankHandler", "DEFAULT_HOST", "DEFAULT_PORT"]


def __getattr__(name):
    if name in __all__:
        from mockbank import server

        return getattr(server, name)
    raise AttributeError(f"module 'mockbank' has no attribute {name!r}")
