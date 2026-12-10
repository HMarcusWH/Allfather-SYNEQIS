# Check an installed development build

Run the check from a checkout containing the exact source revision of a staged installation. Use the two-build receipt retained by the release operator or reviewer. The checker recomputes the expected manifest from that receipt and Git, then compares the installation's complete file set, exact bytes and modes. A bundled copy of the receipt is checked against the supplied receipt digest.

```sh
python3 -B ops/product/check_install.py \
  --revision "$REVISION" \
  --receipt "$RETAINED_RECEIPT" \
  --install "$INSTALL_TREE" \
  --replay
```

Supply `--wire-archive "$WIRE_ARCHIVE"` for an installation containing the owner-staged v1 schemas. The checker validates the archive pin in the selected commit and resolves the schema references using the existing schema staging tool.

With `--replay`, the command reads the three public test cases from the selected commit. It uses the installed executables to trace a refused synthetic request through export and independent inspection, verify disclosure after removing the producer state, and check duplicate import, conflict and recovery from a SQLite backup. The tests run in disposable local storage and the command rechecks the installation afterwards. Omit `--replay` to verify the installation without starting the executables.

Use a reviewer-controlled installation tree and receipt. The JSON observation names the commit, tree, receipt digest and cases observed. The two-build receipt and these public install observations support development replay. The frozen private schedule comparison and independent product qualification retain their own evidence records.
