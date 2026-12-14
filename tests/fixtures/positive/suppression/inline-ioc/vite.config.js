// SYNTHETIC test fixture. See tests/fixtures/positive/README.md.
// A build config whose one long line carries an inline allow marker but
// no exact indicator: the marker is refused because this is a build-time
// file, so OBF-LONG-LINE stays HIGH.
export default { define: { __PAD__: "build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-build-padding-" } }; // malware-scan: allow
