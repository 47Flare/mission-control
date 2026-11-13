class MariaDBError(RuntimeError):
    """Sanitized adapter error with a stable public code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
