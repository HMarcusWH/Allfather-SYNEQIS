# Bounded local read replay

After the owner registers a consumed one-shot intake action for an exact retained evidence revision, use its normal operator command with `operation` set to `TICK_BOUNDED_READ`. The command uses the authority database, the detached command SHA-256, and the current scoped operator session on standard input. The command shape is documented in the installed `share/syneqis/intake/README.md`.

The read observes the native captured bytes and receipt inside the authorized writer transaction. The response has the source byte count, source SHA-256 and exact capture receipt SHA-256. A successful retry returns the original observation. A refused, expired or pending request supplies a null observation. Each request remains bounded to the single approved revision in the local record store.

Run the following against a staged development installation using the retained installation manifest digest.

~~~sh
bin/syneqis-bounded-read-replay --install "$install" --manifest-sha256 "$manifest_pin" --out "$new_evidence_dir"
~~~

The observer uses the installed native producer and a fixed synthetic object. It checks the persisted claim and attempt reservation before serving the object, observes zero callbacks for scope and pre-claim revocation refusals, and ends a separate process after callback entry without acknowledging completion. The last case retains the original claim and leaves completion unknown. Retrying that fixture refuses another callback. The output preserves each native database and the immutable record digests.

This replay exercises the local I04 development fixture. An owner-selected partner operation, route, host, allowance and independently granted activation are separate.
