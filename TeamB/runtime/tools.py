"""Simulated resources. No real files, email, or records are changed."""


class ToolRegistry:
    def __init__(self):
        self._resources = {}

    def register(self, resource, action, fn):
        self._resources[(resource, action)] = fn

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