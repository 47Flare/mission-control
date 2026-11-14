# Standalone Core release packaging

The standalone Core loads approved optional plugins from their verified wheel
installations. Do not ship source-checkout copies of optional plugin packages
inside the Core release directory: the import-origin check will reject a wheel
when the release tree shadows its package.

When building a standalone release from this repository, omit the top-level
plugin source trees `activity_plugin/`, `filer_plugin/`, `hosting_plugin/`,
`maily/`, `plugins/`, and `ticker_gateway/`. The directories remain in Git for
their existing development and compatibility purposes; this packaging rule
applies only to the standalone Core artifact. Keep approved plugin wheels in
the host venv and preserve the host-owned catalog and allowlist separately.

Before switching the systemd working directory, inspect the archive and verify
that none of those roots are present. Preserve the current release and private
instance data for rollback. After restart, validate Core health and confirm the
expected installed plugin versions in the Plugin Manager.

Optional non-secret string settings left blank in the Core settings form are
stored as unset values. Blank secrets continue to preserve the previously
stored secret; removing a secret requires its explicit clear control.
