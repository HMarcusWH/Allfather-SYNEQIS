# Bounded local read replay

Run the following against a staged development installation using the retained installation manifest digest.

~~~sh
bin/syneqis-bounded-read-replay --install "$install" --manifest-sha256 "$manifest_pin" --out "$new_evidence_dir"
~~~

The observer uses the installed native producer and a fixed synthetic object. It checks the persisted claim and attempt reservation before serving the object, observes zero callbacks for scope and pre-claim revocation refusals, and ends a separate process after callback entry without acknowledging completion. The last case retains the original claim and leaves completion unknown. Retrying that fixture refuses another callback. The output preserves each native database and the immutable record digests.

This replay exercises the local I04 development fixture. An owner-selected partner operation, route, host, allowance and independently granted activation are separate.
