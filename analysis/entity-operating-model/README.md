# Local entity operating topology

This bounded R02-EOM read model groups one focal organization's observed first-degree relationships by native predicate and direction. It shows the focal and counterparty labels at one frozen native cut, then keeps the exact N02 observation positions and version pins behind each displayed relationship and group. The result describes observed topology for one source, tenant, workspace and UTC window. Strategy, intent, capability, causal diagnosis and external reality require separate evidence and review.

## Rebuild a known operating view

Use an owner-custodied N02 store containing the N13 history observations. An independent holder retains the expected `prefix_sha256` from `syneqis-history checkpoint` and the `report_sha256` from the exact `syneqis-history twins` projection. These pins belong to the requested cut and window and must come from outside the offered view.

```sh
bin/syneqis-eom "$records_db" "$source" "$tenant" "$workspace" \
  "$through" "$prefix_pin" "$start_utc" "$end_utc" "$twin_pin" "$entity_id"
```

The companion invokes the installed native twin reader, which reconstructs the source prefix before projecting the admitted heads. The companion checks the exact twin digest and basis. Supply `--require-relationship EDGE_ID` for a focal relationship that the requester requires in order to use the view. A missing, held or unrelated required relationship causes refusal. Without a required edge, the result records the admitted edges and the native scope's separate holds. An observed count of zero describes the frozen read model and carries no claim about unobserved relations.

Each group and relation cites `source_positions` in the report's `source_observations`. A locator contains the exact scoped native reference, original reference and payload SHA-256 pins, effective time and predecessor. Put its `reference` object into a local file and run the normal `syneqis-cli record-inspect --db "$records_db" --identity "$locator"` to check the retained revision against those pins. Earlier locators remain available after corrections. The cited head, in contrast, follows the admitted cut. The report includes a SHA-256 over its canonical JSON body.

The companion reads local state and writes its report to standard output. It does not publish or dispatch any action. Invoke the browser or marketing product separately under its own qualification and authority. For a build tree, use `python3 -B analysis/entity-operating-model/eom.py --bin-dir "$install/bin"` with the same arguments.

Run the native integration test with `SYNEQIS_BIN_DIR="$install/bin" python3 -B analysis/entity-operating-model/test_eom.py`. It imports public fixtures using the installed N02 CLI, obtains the actual N13 twin report and independently inspects the native provenance locators.
