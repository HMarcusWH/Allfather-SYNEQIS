# Local prospect qualification evidence

`syneqis-cli qualify-prospect --db RECORDS --request REQUEST.json --request-sha256 PIN` reads independently selected record revisions from the existing native store. The installed qualification witness shows the complete invocation, including native import and submission of the resulting bytes to council and arbitration.

A `syneqis-fit-request/v1` document has an exact workspace scope, `as_of` UTC instant, `offer` and `signal` selections, and a nullable `icp` selection. Each selection is an `EVIDENCE` reference and a raw payload SHA-256. Qualification reopens the existing store read-only, checks exact scope and digests, and binds stored positions and original reference bytes in its output.

The `syneqis-fit-offer/v1` and `syneqis-fit-signal/v1` bodies carry their native catalogue or release status, a half-open validity window and pre-normalized ASCII term arrays. The signal has a nullable declared company size band. A separately selected `syneqis-icp/v1` body carries its own active window, industries, geographies, size band, buyer-role classes and excluded segments. Each matching dimension uses whole-entry term matching. The implementation uses bounded, exact count comparisons for offer coverage and reports the ICP component separately. A measured zero overlap and an unmeasurable input have distinct states. An ICP exclusion gives a hold even if the lexical result is strong.

The product owns output review and release through its existing council, adjudication, approval and scoped publication routes. The qualification receipt itself records the analytical evidence for review. The shipped assumptions apply to explicitly imported organizational evidence. Migration and parity for supplier catalogue, live signal admission and prospect queue storage need their own receiving evidence.

The opt-in `syneqis-fit-request/v2` requires a `syneqis-fit-signal/v2`
with two extra fields. Supply `observed_at` and the complete
`syneqis-history resolve` receipt as `selection`. The selection's window
must end by the observation time, which must be no later than `as_of`.
An unresolved or ambiguous selection holds both fit and ICP scores at
null. The v2 result retains the selection and history pins. The signal
owner is responsible for the source history. The fit command checks the
supplied selection and cannot re-observe its separate history store.
