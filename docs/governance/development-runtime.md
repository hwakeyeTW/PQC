# Shared Ansible development runtime

Use existing verified compliant runtime first. Only when needed, use approved Ansible 2.19.11 R1 bundle, following [original delivery](https://github.com/hwakeyeTW/PQC/issues/3#issuecomment-7126915196). Static review/planning needs no restore. No routine reinstall, repack, version change or dependency download.

Designated private location: hwakeyeTW/PQC-Artifacts, runtimes/ansible-21911-r1/. Index commit befc04f72569af2a3e9100d851a5a6490e19fc7e contains README and SHA256SUMS only (UPLOAD_PENDING at that commit). Check actual current status; use repository acquisition only after original ZIP and PACKAGES.json publication and fixed-commit byte verification. Until then use Owner original attachments. Do not claim binary connector support or availability without evidence. The proposed repository acquisition policy has not yet been synchronized to Issue #1; original approved acquisition remains valid.

Verify original approved SHA-256, manifest, safe entries, ABI/SONAME, offline restore and original 21 smoke checks/DEV_RUNTIME_READY contract. No automatic package acquisition. Development runtime is not actual Controller/OL qualification or release QA. Record missing capability as NOT_TESTED/BLOCKED or necessary safety HOLD. Preserve original unique copies pending backup.
