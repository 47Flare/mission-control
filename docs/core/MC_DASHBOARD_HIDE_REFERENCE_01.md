# MC-DASHBOARD-HIDE-REFERENCE-01

Core2 Reference remains installed and active, but its development navigation is
excluded from the Mission Control Dashboard by host-owned presentation metadata
in `core/dashboard_shell.py`.

The visibility filter uses the plugin's declared navigation keys and paths and
is applied to the shared Dashboard tool catalogue and plugin-menu projection.
Cards, command search, saved quick actions, and client navigation therefore use
the same filtered catalogue. The Plugin Manager does not use this presentation
metadata, so Superadmin can still inspect and manage the plugin there.

This is not an authorization rule. It does not unmount routes, change route
policies, or grant access. Direct access continues through the existing Core
route authorization.

Focused validation:

- dashboard plugin visibility, including client and Superadmin catalogues;
- pinned quick actions exclude hidden entries;
- standalone composition keeps Core2 Reference enabled and its authenticated
  endpoint mounted while hiding its Dashboard card;
- Plugin Manager remains available to Superadmin.
