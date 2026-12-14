# sockets-js 4.1.0

Dependency-free Linux socket telemetry for Node.js 22+. GPL-3.0-or-later.

```sh
node main.js --help
node main.js --extended --processes
node main.js --dashboard --interval 2
node main.js --watch --ndjson --count 10
node main.js --watch --csv --count 10
node main.js --namespace-pid 1 --extended --json
node main.js --snapshot baseline.json --extended
node main.js --diff baseline.json --extended
node main.js --self-test
```

The original CLI and INI configuration are retained. Watch JSON is now newline-delimited. Dashboard implies watch and extended collection; use `--count` for finite runs. `--pressure` enables extended collection, including a retransmission ratio proxy (retransmitted segments / outgoing segments, not a packet loss estimate). Rates require two comparable samples. Snapshot comparison checks boot and namespace identity and compares socket gauges; it is not a full historical counter diff. Snapshot files are created exclusively, without overwriting existing files.

TCP/UDP memory is reported in pages; fragment memory is reported separately in bytes. Large MIB counters are represented as decimal strings when necessary to preserve precision. Rates are approximate floating-point values. Some legacy extended protocol fields still use safe-integer parsing. Process attribution is best-effort, limited by procfs permissions and races; shared sockets may appear under multiple processes. Namespace inspection does not enter or modify the target namespace. A target PID may exit or change namespace during collection. The reader bounds bytes and lines and checks allowed roots; it is not a security sandbox against concurrent filesystem changes. Use trusted configuration and output paths. The utility does not modify kernel settings.

## Validation

Run `node --check main.js` and `node main.js --self-test`. Live tests require Linux procfs. No npm installation is needed.
