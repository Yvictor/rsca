"""Exercise the installed wheel using only the throwaway Rust fixtures."""

from pathlib import Path

from pyrsca import PyTWCA

fixtures = Path(__file__).resolve().parents[1] / "rsca" / "tests" / "fixtures"
for name in ("legacy_rc2_3des.pfx", "modern_aes256.pfx"):
    path = str(fixtures / name)
    ca = PyTWCA(path, "A123456789", "127.0.0.1")
    if not ca.sign("test"):
        raise AssertionError(f"{name} produced an empty signature")

    try:
        PyTWCA(path, "wrong_password", "127.0.0.1")
    except ValueError:
        pass
    else:
        raise AssertionError(f"{name} accepted a wrong password")
    print(f"{name} passed")
