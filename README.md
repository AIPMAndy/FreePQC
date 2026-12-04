# FreePQC

**Know where your code depends on today's cryptography. Prepare for tomorrow's.**

FreePQC is an open-source, local-first scanner that inventories cryptographic signals in source code and configuration, highlights algorithms that need post-quantum migration planning, and produces evidence-backed Markdown, JSON, SARIF and migration worklist reports.

[English](#english) · [简体中文](#简体中文) · [Security](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [Detection rules](docs/RULES.md) · [Roadmap](docs/ROADMAP.md)

## English

### Why FreePQC?

A quantum computer capable of running Shor's algorithm at cryptographically relevant scale does not exist today. That does not make migration a problem to postpone indefinitely. Sensitive data may need protection for years, and large organisations can take years to inventory dependencies, test replacements, and migrate production systems.

FreePQC helps engineering teams answer a practical first question:

> Where in this repository do we appear to use cryptography that should be reviewed as part of post-quantum readiness?

### What it does

- Scans source code, common configuration files, and dependency manifests locally.
- Flags visible use of RSA, finite-field Diffie–Hellman, elliptic-curve key exchange, and classical public-key signatures for migration review.
- Separately identifies legacy MD5/SHA-1 references, TLS configuration references, cryptographic libraries, and standardised PQC algorithm markers.
- Reports file, line, matched evidence, confidence, risk context, and suggested next steps.
- Exports Markdown, JSON, SARIF 2.1.0, evidence-linked migration worklists, or machine-readable review inventories.
- Runs without an API key, AI model, network connection, or third-party runtime dependency.

### What it does not do

FreePQC is an early-stage triage and inventory tool, **not** a cryptographic audit, penetration test, compliance certification, or proof that a system is quantum-safe. Pattern matching can miss dynamically selected algorithms, wrappers, generated code, binaries, vendored dependencies, runtime configuration, and cryptography hidden behind services. Findings require human review.

A mention of ML-KEM, ML-DSA, or SLH-DSA is not proof of a correct or secure implementation. Likewise, a scan with no findings is not proof of post-quantum readiness.

### Quick start

Requires Python 3.10 or newer. No third-party runtime packages are required.

    git clone https://github.com/AIPMAndy/FreePQC.git
    cd FreePQC
    python -m freepqc scan . --format markdown --output freepqc-report.md

Or install the command:

    python -m pip install .
    freepqc scan /path/to/repository --format markdown --output pqc-readiness.md

JSON output:

    freepqc scan . --format json --output pqc-readiness.json

Use a CI-friendly exit code when high-severity findings are present:

    freepqc scan . --fail-on high

Fail the CI job if configured safety limits truncate the scan:

    freepqc scan . --fail-on-truncated

Default safety limits are 100,000 directory entries, 2,000 candidate files, 1 MB per file, 32 MB total input, and 5,000 findings. Override them with `--max-entries`, `--max-files`, `--max-file-bytes`, `--max-total-bytes`, and `--max-findings` when needed. Exit code 3 indicates an incomplete scan when `--fail-on-truncated` is enabled. All report formats provide scope counts, configured limits, and explicit incomplete reasons. See [scan coverage and limits](docs/COVERAGE.md) for exact semantics.

The scanner never uploads source code. It skips common key and certificate containers and sensitive directories by default. Reports contain matched algorithm markers rather than entire source lines and are written locally. Reports avoid including the absolute local checkout path. Existing output files are never overwritten; choose a new report path for each run.

### Engineering workflow (v0.2)

    python -m freepqc scan . --format sarif --output pqc.sarif
    python -m freepqc scan . --format plan --output migration-worklist.md

SARIF is intended for code-scanning review, not CVSS vulnerability scoring. See [CI and migration workflow](docs/WORKFLOW.md) for optional GitHub integration, safe report handling, and migration acceptance criteria.

### Optional Python syntax analysis (v0.3)

    python -m freepqc scan . --python-mode ast --format json --output pqc-ast.json

AST mode resolves selected known Python cryptographic calls and unambiguous module-level imports, including aliases. It ignores incidental comments and strings, but can miss dynamic calls, wrappers, nested imports, shadowed names and unsupported APIs. Non-Python files continue to use text rules. Text mode remains the default for broad inventory. If parsing fails or AST limits are reached, FreePQC falls back to text, reports the fallback count, and marks the scan incomplete.

### Compare reviewed scans (v0.4)

    freepqc scan /path/to/repository --format json --output baseline.json --fail-on-truncated
    # After a code change, run with identical settings and keep reports outside the scanned tree.
    freepqc scan /path/to/repository --format json --output current.json --fail-on-truncated
    freepqc compare baseline.json current.json --fail-on-new high

The offline comparison counts added, removed and unchanged source markers by rule, relative file, analysis method and matched marker, ignoring line shifts. Incomplete reports, different versions and incompatible settings are rejected. Coverage deltas highlight changes in observed skip/exclusion counts. A removed marker is not proof of remediation. See [baseline comparison](docs/BASELINE.md).

### Export a machine-readable migration review inventory (v0.5)

    freepqc scan /path/to/repository --format inventory --output review-inventory.json --fail-on-truncated

Group source markers by rule and relative file, retaining line, analysis method, confidence and count. Each group has a deterministic ID, a review track, and explicitly unverified status. Owner, actual deployment, protocol, business criticality, confidentiality/signature lifetime, migration lead time and other review fields start as null. Raw matched evidence is omitted. This is an engineering review template, not a verified asset inventory or business-risk ranking. See [inventory contract and workflow](docs/INVENTORY.md). Keep the output outside the scanned tree.

### Example finding

    HIGH  PQC-001  Classical public-key cryptography: RSA
    src/auth/keys.py:18
    Evidence: rsa.generate_private_key
    Why it matters: RSA relies on integer factorisation, which a sufficiently capable
    fault-tolerant quantum computer running Shor's algorithm could break.
    Next step: Inventory the affected protocol and data lifetime. Plan a standards-based
    migration, test interoperability, and use an approved hybrid transition where appropriate.

### Current detection coverage

| Area | Initial detection | Interpretation |
|---|---|---|
| RSA | Code/API and configuration markers | High-priority migration review |
| Finite-field DH | DH API and configuration markers | High-priority migration review |
| ECC / ECDH | X25519, ECDH, common curves and APIs | High-priority migration review |
| Classical signatures | ECDSA, EdDSA, Ed25519, RSA signatures and related markers | High-priority migration review |
| MD5 / SHA-1 | Common API and algorithm markers | Separate legacy-cryptography review; not a PQC finding |
| AES / ChaCha20 / SHA-2 / SHA-3 | Common cipher and hash markers | Inventory only; review key sizes and context separately |
| PQC markers | ML-KEM, ML-DSA, SLH-DSA and predecessor names | Inventory signal only; not implementation validation |
| TLS | TLS/SSL version references | Manual protocol and hybrid-support review |
| Crypto libraries | Common library references | Dependency inventory only |

The initial rule set is intentionally conservative and will evolve with test fixtures and community feedback.

### Post-quantum migration references

Start with the standards, not a home-grown algorithm:

- NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
- NIST FIPS 204 — Module-Lattice-Based Digital Signature Algorithm (ML-DSA).
- NIST FIPS 205 — Stateless Hash-Based Digital Signature Algorithm (SLH-DSA).
- NIST Post-Quantum Cryptography project and migration guidance.

Do not replace cryptographic algorithms by search-and-replace. Select validated implementations, check protocol support, plan hybrid interoperability where appropriate, test performance and rollback, and get qualified security review.

## 简体中文

### FreePQC 是什么？

FreePQC 是一个开源、本地运行的后量子密码学准备度扫描工具。它帮助开发者盘点代码和配置中出现的密码学算法、API 与依赖，识别需要纳入后量子迁移评估的部分，并生成带文件位置和代码证据的报告。

**第一版先解决一个具体问题：我的项目里，哪些地方可能依赖未来需要迁移的传统公钥密码技术？**

### 当前功能

- 本地扫描源代码、常见配置文件和依赖清单。
- 识别 RSA、有限域 Diffie–Hellman、椭圆曲线密钥交换和传统公钥签名相关线索。
- 单独标记 MD5/SHA-1、TLS 配置、密码学库、对称密码 / 哈希和 PQC 算法名称。
- 输出文件路径、行号、匹配到的算法标记、风险背景和建议，不复制整行源代码。
- 支持 Markdown、JSON、SARIF 2.1.0、迁移任务清单和机器可读评审清单。
- 无需 API Key、无需调用大模型、无需联网，也没有第三方运行时依赖。

### 重要边界

FreePQC 目前是早期的风险盘点和分诊工具，不是正式密码学审计、渗透测试、合规认证，也不能证明系统已经具备后量子安全能力。它基于规则扫描，可能漏掉动态算法选择、封装调用、生成代码、二进制文件、运行时配置和外部服务中的密码学实现。扫描结果必须由工程师复核。

发现 ML-KEM、ML-DSA 或 SLH-DSA 字样，不代表实现正确或安全；没有发现问题，也不代表系统已经完成后量子迁移。

### 快速开始

需要 Python 3.10 或更新版本。

    git clone https://github.com/AIPMAndy/FreePQC.git
    cd FreePQC
    python -m freepqc scan . --format markdown --output freepqc-report.md

输出 JSON：

    python -m freepqc scan . --format json --output freepqc-report.json

扫描过程不会上传源代码，报告保存在本地。默认限制为最多 100,000 个目录条目、2,000 个候选文件、单文件 1 MB、总输入 32 MB、最多 5,000 条发现；可通过命令行参数调整。所有报告均提供实际观察范围、跳过原因、预算及不完整原因；被排除目录的子文件不遍历、不估算。显式扫描敏感目录或其中的文件会被拒绝。详见 [覆盖范围与限制](docs/COVERAGE.md)。

### 工程集成与迁移清单

    python -m freepqc scan . --format sarif --output pqc.sarif
    python -m freepqc scan . --format plan --output migration-worklist.md

详见 [CI 与迁移工作流](docs/WORKFLOW.md)。

### 可选 Python AST 分析

    python -m freepqc scan . --python-mode ast --format json --output pqc-ast.json

AST 模式分析受支持的密码学 API 调用和明确的模块导入别名，减少注释和普通字符串引起的误报。动态调用、封装及其他未支持的语法仍可能漏报，非 Python 文件继续使用文本扫描。解析失败或超限时降级为文本扫描并明确标记扫描不完整。

### 扫描基线对比

    freepqc compare baseline.json current.json --fail-on-new high

使用同一项目、同版本、同扫描设置的两份完整 JSON 报告（报告保存在扫描树外）。比较新增、消失与未变的密码学线索，忽略单纯行号移动，保留重复线索计数；发现新增高优先级线索时可令 CI 返回 2。不完整或不兼容的报告会返回 1，不会误判为零新增。详见 [基线对比](docs/BASELINE.md)。

### 机器可读迁移评审清单

    freepqc scan /path/to/repository --format inventory --output review-inventory.json --fail-on-truncated

按规则与相对文件分组，保留行号、分析方法、置信度和次数；每组拥有稳定 ID、评审类型和待核验状态。系统负责人、实际部署、协议、业务关键性、数据保密期、签名信任期及迁移耗时等字段均为 null，由工程团队核实填写。清单不包含原始匹配文本，不是已验证的资产清单，也不自动推断业务迁移优先级。详见 [清单结构与工作流](docs/INVENTORY.md)。

### 项目原则

1. 先提供可验证的代码证据，再使用 AI 解释。
2. 本地优先，默认不上传客户代码。
3. 不夸大风险，不把算法名称匹配包装成安全结论。
4. 不自创密码学算法，只对接经过标准化和验证的实现。
5. 先做好扫描、盘点和迁移辅助，再逐步扩展企业工作流。

## Development

    python -m pip install -e ".[dev]"
    pytest -q

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [Threat model](docs/THREAT_MODEL.md), and [Roadmap](docs/ROADMAP.md).

## License

MIT. See [LICENSE](LICENSE).

---

Built by [AI 酋长 Andy](https://github.com/AIPMAndy). Contributions and security feedback are welcome.
