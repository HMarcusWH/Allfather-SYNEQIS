# Company observations and briefing inputs

This local N12 slice takes a scoped N09 capture receipt, its independently supplied SHA-256 pin, and its original competition observation bytes. N09 or an authorized owner observer supplies those bytes under current authority. The store verifies both hashes, the versioned capture shape and route, and the complete source reference under its provisioned workspace. An observation must supply a typed competitor ID and a complete map of up to 16 named text facts. An incomplete map cannot turn unobserved values into removals.

The store keeps one immutable stream per native source within that workspace. New revisions compare against the expected stream head in the writer transaction. The first is a baseline. Later complete observations produce a deterministic, ordered diff only when facts change. A one-shot correction also has to link to the previous capture's request under the same owner. An exact retry or a second capture of the same version cannot create a new signal. Changed bytes for the same native reference, foreign scope, out-of-order sources and competing successors are refused.

The briefing input commits to both capture and native payload hashes and provides the two ordered evidence citations. The signal hash determines a stable N04 proposal ID. Submit the briefing bytes with those citations through the normal scoped mission and proposal path. The body records `AWAITING_ADJUDICATION`. M08 owns the verdict. N10 owns any approved audience projection and publication.

```sh
syneqis-competition --out NEW_DIRECTORY
```

The command runs a synthetic baseline, a correction and a reopened retry. It emits the canonical briefing input and keeps the original observation rows and one signal in `competition.sqlite3`. The fixture supplies the capture preimages directly. Automated capture receipt extraction, richer feature detection, watchlists, battlecards and audience release integration remain open.

Source behavior was traced to the BI P01 `change-detection.ts`, `company-signals.ts` and `acceptance-sf-p01.test.ts` files at `78d5a069`, and the Loopia P01 `Capture.php`, `ObservationHistory.php` and `ChangeDetection.php` files at `f0a622f5`. This implementation uses the existing native digest, scope and proposal contracts.
