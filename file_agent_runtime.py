"""Build a single-hosting read-only agent instance from trusted local config."""
import re

from file_transport import ReadOnlyAgentProtocol, ReadOnlyAgentWSGI
from nonce_guard import SQLiteNonceGuard
from reviewed_read import DynamicReader, ReviewedReader, StorageMeasurementReader


HOSTING_ID = re.compile(r'^[0-9a-f]{32}$')


class FileAgentRuntime:
    """One process instance is confined to one explicit hosting root."""
    def __init__(self, engine, application):
        self.engine = engine
        self.application = application

    def close(self):
        self.engine.close()


def build_file_agent(hosting_id, root, audit_path, key, reviewed, nonce_database,
                     dynamic_enabled=False, dynamic_paths=None,
                     dynamic_exceptions=None):
    if not isinstance(hosting_id, str) or not HOSTING_ID.fullmatch(hosting_id):
        raise ValueError('invalid hosting identity')
    # Import the Linux-only engine only in the agent runtime, not the dashboard.
    from agent import Engine
    engine = Engine(root, audit_path, hosting_id=hosting_id)
    try:
        if dynamic_enabled:
            if not isinstance(dynamic_paths, (set, frozenset)) or not dynamic_paths:
                raise ValueError('dynamic laboratory reads require explicit path allowlist')
            exceptions = frozenset(dynamic_exceptions or ())
            reader = DynamicReader(engine, dynamic_paths, exceptions)
        else:
            reader = ReviewedReader(engine, reviewed)
        nonce_guard = SQLiteNonceGuard(nonce_database)
        reader = StorageMeasurementReader(reader, engine)
        protocol = ReadOnlyAgentProtocol(key, hosting_id, reader, nonce_guard)
        return FileAgentRuntime(engine, ReadOnlyAgentWSGI(protocol))
    except Exception:
        engine.close()
        raise
