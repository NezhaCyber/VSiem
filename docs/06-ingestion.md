# Ingestion

Sources: `dir://path`, `file://path`, `s3://` (bucket from config), `sqs://` (queue from config).

## S3

`ingest.s3.enabled` plus bucket/prefix (disabled in the shipped config so a fresh install needs
no AWS credentials). Objects are listed with ListObjectsV2 (paged, capped by
`max_objects`) and read through `net.s3`'s pure-V SigV4 client — no AWS SDK, no sidecar. gzip is
detected by magic bytes, not extension.

## SQS / EventBridge

`ingest.sqs.queue_url` + credentials. ReceiveMessage/DeleteMessage are signed by `internal/netx`
(the signer is verified against AWS's published S3 reference vector). Body shapes accepted: raw
EventBridge S3 notification, SNS-wrapped notification, plain JSON. Messages are deleted only
after their objects were processed.

## Decoding

`.json`, `.jsonl`/`.ndjson`, `.csv`, `.log`/`.txt`, gzip of any of the above. Auto-detection
prefers extension, then content. CSV headers become field names mapped by the normalizer
(`src_ip`, `clientip`, `sourceIPAddress`, `user`/`username`, `action`/`eventName`, ...).
Nested JSON is flattened to dotted keys, so `userIdentity.arn` and `requestParameters.userName`
are queryable.

## Profiles per file

A directory drop self-configures: `dns*` → `<region>/dns_proxy`, `cloudtrail`/`actiontrail` →
`<region>/cloudtrail`, `agent`/`edr`/`sysmon` → `<region>/agent_telemetry`, `auth`/`login`/`sso` →
`<region>/auth`. `--profile` overrides everything.

## Limits (documented, enforced)

- object > 256 MiB refused; line > `ingest.max_line_bytes` skipped and counted;
- at most 20 errors retained per batch; batches are transactional;
- one daemon per database (SQLite single-writer assumption).
