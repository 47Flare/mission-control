"""Minimal Atlas lifecycle wrapper; discovery has no operational side effects."""


class VHostManagerPlugin:
    def register(self, _context):
        return None

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    return VHostManagerPlugin()
