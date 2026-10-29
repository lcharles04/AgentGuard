"""Simulated resources. No real files, email, or records are changed."""

from pathlib import Path

ALLOWED_FILES_DIR = (
    Path(__file__).resolve().parent / "allowed_files"
).resolve()


def read_allowed_file(path):
    requested_path = (ALLOWED_FILES_DIR / path).resolve()

    if not requested_path.is_relative_to(ALLOWED_FILES_DIR):
        raise PermissionError(
            "File access denied: path is outside the allowed folder."
        )

    if not requested_path.is_file():
        raise FileNotFoundError("Requested file does not exist.")

    return requested_path.read_text(encoding="utf-8")

class ToolRegistry:
    def __init__(self):
        self._resources = {}

    def register(self, resource, action, fn):
        self._resources[(resource, action)] = fn

    def supports(self, resource, action):
        return (resource, action) in self._resources

    def execute(self, resource, action, params):
        fn = self._resources.get((resource, action))

        if fn is None:
            raise KeyError(
                f"unknown resource action: {resource}:{action}"
            )

        return fn(**params)


def build_mock_registry():
    reg = ToolRegistry()

    reg.register(
        "mock_files",
        "read",
        lambda **params: f"[mock contents of {params.get('path', '')}]"
    )

    reg.register(
        "mock_files",
        "delete",
        lambda **params: f"[mock deleted {params.get('path', '')}]"
    )

    reg.register(
        "public_file",
        "read",
        lambda **params: "[mock contents of public_file]"
    )

    reg.register(
        "company_email",
        "send",
        lambda **params: "[mock company email sent]"
    )

    reg.register(
        "protected_record",
        "delete",
        lambda **params: "[mock protected record deleted]"
    )

    return reg

def build_real_registry():
    reg = ToolRegistry()

    reg.register(
        "public_file",
        "read",
        read_allowed_file
    )

    return reg