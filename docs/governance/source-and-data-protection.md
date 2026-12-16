# Source and data protection

Follow [data handling](../development/data-handling.md), [source layout](../development/source-layout.md), [baseline](../development/baseline.md), [#2](https://github.com/hwakeyeTW/PQC/issues/2) and [#4](https://github.com/hwakeyeTW/PQC/issues/4). Historical CI and per-slice QA requirements are subject to R4.1; safety and mirror contracts remain.

Metadata-first; acquire only approved necessary blobs. Do not acquire excluded OIDs or use blanket clone/archive as a fallback. Existing tracked reports.tar.xz is not approved for reading, extraction, redistribution or modification. Preserve canonical Collection and root mirror path/bytes/mode for changed domain files; exceptions require named approval. Review exact changed paths and content before publication.

Public repository, issues, PRs and logs: only approved public source and synthetic or reviewed anonymized material. No real enterprise inventory, hosts, addresses, credentials, raw reports or sensitive logs. Private repo does not waive external disclosure limits. Report/log defaults 0600, directories 0700 per contract. Ignore rules are not security boundaries.

Offline scan/evaluation/reporting must not require Internet, CDN, package proxy or automatic installation. Existing authorized internal routes remain. Existing installed dependencies first; separately approved deployment may use existing proxy to PyPI/official OL RPM sources or approved local packages. Collections require complete local offline dependencies. No new mirror, Internet access or operational settings changes. See [source policy R2](https://github.com/hwakeyeTW/PQC/issues/1#issuecomment-7125166664).

Verify repository identity, visibility, scope, ref and applicable workflow/event/run safety before writes. Zero runs does not prove disabled Actions. No unauthorized workflow execution or settings changes. No new CI/CD, Docker or QA platform.
