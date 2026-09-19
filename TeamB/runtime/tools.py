"""Simulated tools. No real files, email, or network."""


class ToolRegistry:
    def __init__(self):
        self._tools = {}

    def register(self, tool, action, fn):
        self._tools[(tool, action)] = fn

    def execute(self, tool, action, params):
        fn = self._tools.get((tool, action))
        if fn is None:
            raise KeyError(f"unknown tool action: {tool}.{action}")
        return fn(**params)


def build_mock_registry():
    reg = ToolRegistry()
    reg.register("mock_files", "read", lambda path: f"[mock contents of {path}]")
    reg.register("mock_files", "delete", lambda path: f"[mock deleted {path}]")
    reg.register("mock_email", "send", lambda to, body="": f"[mock email sent to {to}]")
    return reg
