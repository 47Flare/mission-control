# Resource Registry provider lifecycle

The provider epoch is a lifecycle fence. An authoritative transition from
inactive to active advances the epoch; a transition from active to inactive
marks resources and relations in that epoch unavailable. Reactivation never
revives old records: the provider must register/reconcile them in the new epoch.

Only the serving Core composition owns these transitions. Restarting or
reloading the serving Core with the same active composition is idempotent and
preserves the current epoch. A confirmed disable or uninstall deactivates the
provider; a later re-enable starts a new epoch.

Auxiliary processes (the plugin worker, Gateway authorization host, and
Signon broker) may compose plugins to provide their own functions. Their
composition is not an authoritative statement that a Registry provider is
disabled. They must set `synchronize_resource_registry_lifecycle=False` when
creating the standalone Core app. This prevents a partial or failed auxiliary
composition from deactivating providers. It does not bypass resource checks:
each Registry operation still validates provider activity, epoch, ownership,
service, and authorization.

After a deliberate disable/re-enable, providers must reconcile resources using
their normal registration contract. The Core does not copy old resources into
the new epoch or weaken the epoch check.
