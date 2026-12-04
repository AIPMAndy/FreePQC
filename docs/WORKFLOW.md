# Engineering and migration workflow / 工程与迁移工作流

## 1. Start locally

    python -m freepqc scan /path/to/your/repo --format markdown --output readiness.md
    python -m freepqc scan /path/to/your/repo --format plan --output migration-worklist.md

Only scan source trees you are authorized to inspect. Review findings in context. Confirm actual deployment, vendor support, data lifetime, and ownership. Do not equate source markers with an exploitable vulnerability.

## 2. CI inventory gate

For existing applications, first establish the inventory and review owners rather than blocking all development on existing markers.

    python -m freepqc scan . --format json --output pqc.json --fail-on-truncated

Exit codes: 0 completed; 1 operational error; 2 configured priority threshold met; 3 incomplete scan when the incomplete-scan gate is enabled. Directory-entry, file, byte and finding limits, filesystem read/traversal errors or detected file changes, and AST fallbacks mark the scan incomplete. Normal exclusions are still outside the scope. Consult [coverage metadata](COVERAGE.md) to distinguish observed exclusions from processing failures.

Use a reviewed list of exclusions with repeated --exclude arguments. Do not interpret excluded systems as safe.

## 3. Optional SARIF integration

    python -m freepqc scan . --format sarif --output pqc.sarif

SARIF 2.1.0 uses stable rule IDs and source-root-relative file locations. It marks findings as engineering review notes or warnings rather than assigning fabricated vulnerability scores.

For GitHub code scanning, review the report locally first, ensure code scanning is available for the target repository, and follow GitHub's documentation for uploading third-party SARIF results:

https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github

An upload transmits finding metadata to GitHub. FreePQC does not upload anything automatically. Reports contain relative file paths and finding metadata, which may be sensitive. SARIF does not include the absolute local checkout path. Use an isolated checkout and appropriate access controls. Do not upload confidential reports to public repositories.

## 4. Migrate only after confirming the system

For each validated dependency:
- Identify key establishment versus signature versus symmetric cryptography.
- Record required confidentiality lifetime, signing trust lifetime, owner, and business impact.
- Evaluate migration lead time, library and protocol support, and operational risk.
- Prioritize long-lived confidential data and critical systems after human review.
- Test approved algorithms and hybrid protocol support where applicable.
- Verify interoperability, performance, key lifecycle, and rollback.
- Retain the evidence and repeat the scan after changes.

Standards: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and the NIST IR 8547 migration guidance published October 2026.

https://csrc.nist.gov/pubs/ir/8547/final

## 5. 中文实施原则

先做密码学资产盘点，再核实实际运行环境；先验证风险和系统负责人，再制定迁移顺序。对于需要长期保密的数据，应结合保密期限、迁移耗时和不同量子风险情景进行评估，而不是假设一个确定的量子计算机出现日期。扫描报告可接入工程审核，但不是安全认证。生产迁移必须由有资质的安全工程人员复核。

## Optional syntax-aware Python review

    python -m freepqc scan . --python-mode ast --format json --output ast-inventory.json --fail-on-truncated

Use both text and AST reports for complementary inventory. See [AST mode](AST.md). Reports are not uploaded automatically.

## Compare reviewed baselines

    freepqc compare /reports/baseline.json /reports/current.json --fail-on-new high

See [baseline comparison](BASELINE.md). Use identical settings and keep reports outside the scan tree. The gate counts newly observed markers, not vulnerabilities. Incompatible and incomplete reports fail with exit 1.

## Machine-readable review inventory

    freepqc scan /path/to/repository --format inventory --output review-inventory.json --fail-on-truncated

Use this as a source-marker review template for local engineering tools. Review fields are initially null; the scanner does not infer ownership, deployed assets, business impact, or migration urgency. See [inventory contract](INVENTORY.md).
