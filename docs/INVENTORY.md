# Machine-readable migration review inventory / 机器可读迁移评审清单

Generate an offline review template from a scan:

    freepqc scan /path/to/repository --format inventory --output review-inventory.json --fail-on-truncated

Keep reports outside the scanned directory. The output file must not already exist.
Exit codes match other scan formats (0 success, 1 operational error, 2 selected
review-priority threshold, 3 incomplete scan when the gate is enabled).

## JSON contract v1.0

The top-level tool is "FreePQC inventory", inventory_kind is
"unverified-source-marker-groups", and tool_version identifies the implementation.
marker_count is the number of source findings; group_count equals the length of
groups. scan_scope carries the scan limits, coverage, scope fingerprint,
truncation, incomplete reasons and AST analysis counts. An incomplete scan can
omit entire groups or some locations.

Each group is a single rule ID plus a repository-relative file. group_id is a
SHA-256 digest of those two strings encoded as a compact JSON array. It is stable
across line shifts within a project; rename or rule changes change the ID.
It neither identifies/authenticates the repository nor tracks individual markers.
Keep project identity external to the template and review provenance.

A group contains the rule_id, file, category, algorithm_signal, review_priority,
review_track, review_status (initially "unverified"), marker_count, locations,
suggested_review, and review_fields. Locations retain line (one-based),
analysis_method, confidence, and count; their counts sum to the marker_count.
No raw matched marker or source line is repeated. Counts are not asset counts.

The review track distinguishes key-establishment review, signature review,
ambiguous public-key purpose, PQC implementation verification, protocol,
dependency, symmetric/hash and legacy-hash review. Tracks are triage categories,
not proven deployed purposes. In particular an RSA or ECC marker may have
multiple possible uses.

All review_fields are initialized to JSON null. Reviewers should establish:

- system and owner
- deployment_verified (true/false only after independent verification)
- cryptographic_purpose, protocol, dependency_version and vendor_support
- business_criticality
- data_confidentiality_months and signature_trust_months (separate concepts)
- migration_lead_months, interoperability_requirements and rollback_requirements
- business_migration_priority, determined by qualified reviewers, not the scanner

These fields are placeholders for downstream local review systems. FreePQC
does not import or validate edited inventories, automatically assign ownership,
calculate business risk, or establish runtime assets. Re-exporting a scan creates
a fresh template; retain completed reviews separately and reconcile them by
project, group ID and actual deployed evidence.

## Review workflow

1. Scan a stable checkout with least privilege. Review scan_scope before acting.
2. Review each group against deployed protocols, runtime configuration and owners.
3. Record relevant business context. For confidentiality, use data lifetime and
   migration lead time with explicit hypothetical risk horizons; do not forecast
   a quantum computer's arrival. Review signature trust lifetime separately.
4. Select maintained implementations and applicable standards with qualified
   security reviewers. See the [migration worklist](WORKFLOW.md).
5. Preserve a separately reviewed inventory and rerun scanning after changes.

The inventory is intentionally not a CBOM, SBOM, certification or verified
cryptographic asset inventory. A clean scan does not establish readiness.
No source or report is uploaded. Relative paths and project structure can still
be confidential; review access and redaction before sharing.

中文：清单只整理可见源代码线索，不证明实际部署资产。所有业务信息默认为未知，
由工程团队复核填写。不要用规则优先级替代业务迁移紧迫度；保密期与签名信任期分开处理。
