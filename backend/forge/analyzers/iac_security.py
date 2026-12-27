"""Infrastructure-as-Code Hardening Scanner: Dockerfile, Docker Compose, Kubernetes & Terraform (v3.1).

Zero-dependency native hardening checks absorbing core Hadolint & Checkov rules:
- Dockerfile: root container user, `:latest`/unpinned base images, secrets in ENV/ARG, curl|sh, chmod 777
- Docker Compose & Kubernetes YAML: privileged mode, hostNetwork, docker.sock mounts, public DB ports
- Terraform (.tf): public S3 ACLs, 0.0.0.0/0 SSH/RDP ingress, unencrypted storage
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from forge.models import RepositoryInventory, SecurityFinding, Severity

DOCKER_SECRET_ENV_RE = re.compile(
    r"""(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]\s*\S+"""
)
CURL_PIPE_SH_RE = re.compile(r"""(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b""")
CHMOD_777_RE = re.compile(r"""\bchmod\s+(?:-R\s+)?0?777\b""")
PUBLIC_DB_PORT_RE = re.compile(r"""['"]?0\.0\.0\.0:(?:5432|3306|6379|27017|9200)\b""")
TF_PUBLIC_S3_RE = re.compile(r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""")
TF_UNENCRYPTED_RE = re.compile(r"""(?i)\b(?:storage_encrypted|encrypted)\s*=\s*false\b""")


def _iac_id(rule_id: str, file_path: str, line: int, disc: str) -> str:
    raw = f"{rule_id}|{file_path}|{line}|{disc}"
    return "sec-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _scan_dockerfile(rel: str, text: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    lines = text.splitlines()
    last_from_line = 0
    final_stage_user: str | None = None
    final_stage_user_line = 1

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        upper = stripped.upper()
        if upper.startswith("FROM "):
            last_from_line = lineno
            final_stage_user = None
            parts = stripped.split()
            img = parts[1] if len(parts) > 1 else ""
            if img and img.lower() != "scratch" and not img.startswith("$"):
                if img.endswith(":latest") or (":" not in img and "@" not in img):
                    findings.append(
                        SecurityFinding(
                            finding_id=_iac_id("SEC-IAC-002", rel, lineno, img),
                            rule_id="SEC-IAC-002",
                            category="iac_security",
                            severity=Severity.MEDIUM,
                            classification="verified_configuration_defect",
                            cwe="CWE-829",
                            owasp="A05:2021 Security Misconfiguration",
                            file_path=rel,
                            line_number=lineno,
                            title=f"Unpinned container base image `{img}` in {rel}",
                            explanation="Using `:latest` or omitting an image tag breaks reproducible builds and can pull breaking or compromised upstream layers silently.",
                            evidence=f"L{lineno}: {stripped[:140]}",
                            reproduction=f"Inspect `FROM` directive at {rel}:L{lineno}.",
                            suggested_fix="Pin the base image to an explicit version tag or immutable `@sha256:...` digest.",
                            verification_method="Confirm `FROM` uses an explicit version tag or digest.",
                        )
                    )
        elif upper.startswith("USER "):
            final_stage_user = stripped.split(None, 1)[1].strip()
            final_stage_user_line = lineno
        elif DOCKER_SECRET_ENV_RE.match(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-003", rel, lineno, "docker_secret_env"),
                    rule_id="SEC-IAC-003",
                    category="iac_security",
                    severity=Severity.HIGH,
                    classification="static_indicator",
                    cwe="CWE-798",
                    owasp="A02:2021 Cryptographic Failures",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Potential secret baked into container layer via ENV/ARG in {rel}",
                    explanation="Secrets set via `ENV` or `ARG` persist inside Docker image history and can be extracted via `docker history`.",
                    evidence=f"L{lineno}: {stripped.split('=')[0][:100]}=***REDACTED***",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Use BuildKit secret mounts (`RUN --mount=type=secret,...`) or runtime environment injection instead of `ENV`/`ARG`.",
                    verification_method="Verify `docker history` contains no sensitive values.",
                )
            )
        elif upper.startswith("ADD ") and re.search(r"https?://", stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-004", rel, lineno, "docker_add_url"),
                    rule_id="SEC-IAC-004",
                    category="iac_security",
                    severity=Severity.HIGH,
                    classification="verified_configuration_defect",
                    cwe="CWE-829",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Remote URL fetched with `ADD` (no checksum verification) in {rel}",
                    explanation="`ADD https://...` downloads remote files without integrity verification and cannot be cleaned up cleanly in the same layer.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Fetch with `curl -fsSL`, verify SHA-256 checksum, and unpack in a single `RUN` layer.",
                    verification_method="Confirm remote artifacts verify checksums before execution.",
                )
            )

        if CURL_PIPE_SH_RE.search(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-004", rel, lineno, "docker_curl_pipe"),
                    rule_id="SEC-IAC-004",
                    category="iac_security",
                    severity=Severity.HIGH,
                    classification="static_indicator",
                    cwe="CWE-829",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Unverified remote script piped directly to shell in {rel}",
                    explanation="Piping remote `curl`/`wget` content into `sh`/`bash` executes unverified remote code during container builds.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Download the installer, verify its SHA-256 digest, or install via a pinned package manager.",
                    verification_method="Confirm Dockerfile contains no unverified `curl | sh` pipes.",
                )
            )
        if CHMOD_777_RE.search(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-005", rel, lineno, "chmod_777"),
                    rule_id="SEC-IAC-005",
                    category="iac_security",
                    severity=Severity.MEDIUM,
                    classification="verified_configuration_defect",
                    cwe="CWE-732",
                    owasp="A05:2021 Security Misconfiguration",
                    file_path=rel,
                    line_number=lineno,
                    title=f"World-writable `chmod 777` permission set in {rel}",
                    explanation="Granting `777` permissions allows any user or compromised process inside the container to modify executable files.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Use least-privilege permissions (`chmod 755` for dirs/bins, `644` for files) owned by the non-root runtime user.",
                    verification_method="Verify container filesystem permissions do not use `777`.",
                )
            )

    if last_from_line > 0 and (final_stage_user is None or final_stage_user.lower() in {"root", "0", "0:0"}):
        findings.append(
            SecurityFinding(
                finding_id=_iac_id("SEC-IAC-001", rel, final_stage_user_line if final_stage_user else last_from_line, "root_user"),
                rule_id="SEC-IAC-001",
                category="iac_security",
                severity=Severity.HIGH,
                classification="verified_configuration_defect",
                cwe="CWE-250",
                owasp="A05:2021 Security Misconfiguration",
                file_path=rel,
                line_number=final_stage_user_line if final_stage_user else last_from_line,
                title=f"Container final stage runs as `root` (missing non-root `USER`) in {rel}",
                explanation="Running containers as root increases blast radius dramatically if an application vulnerability leads to container escape.",
                evidence=f"Final stage starting at L{last_from_line} sets USER={final_stage_user or '(unset -> root)'}",
                reproduction=f"Inspect final `FROM` stage in {rel}.",
                suggested_fix="Create a dedicated non-root user and switch to it with `USER appuser` before `CMD`/`ENTRYPOINT`.",
                verification_method="Run `docker run --rm <image> id` and confirm non-zero UID.",
            )
        )

    return findings


def _scan_compose_or_k8s_yaml(rel: str, text: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    lines = text.splitlines()
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.search(r"""^\s*(?:privileged|hostNetwork|allowPrivilegeEscalation)\s*:\s*true\b""", raw):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-006", rel, lineno, stripped[:24]),
                    rule_id="SEC-IAC-006",
                    category="iac_security",
                    severity=Severity.CRITICAL,
                    classification="verified_configuration_defect",
                    cwe="CWE-250",
                    owasp="A05:2021 Security Misconfiguration",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Privileged container / host-network escalation enabled in {rel}",
                    explanation=f"`{stripped}` disables container isolation boundaries and exposes the host kernel/network.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Disable privileged/hostNetwork flags and drop unnecessary Linux capabilities (`cap_drop: [ALL]`).",
                    verification_method="Confirm workload runs without `privileged: true` or `hostNetwork: true`.",
                )
            )
        if "/var/run/docker.sock" in stripped:
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-007", rel, lineno, "docker_sock"),
                    rule_id="SEC-IAC-007",
                    category="iac_security",
                    severity=Severity.CRITICAL,
                    classification="verified_configuration_defect",
                    cwe="CWE-250",
                    owasp="A05:2021 Security Misconfiguration",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Host Docker socket `/var/run/docker.sock` mounted in {rel}",
                    explanation="Mounting the Docker daemon socket grants effective root access to the entire host machine.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Remove `/var/run/docker.sock` mounts or isolate via a narrowly scoped rootless socket proxy.",
                    verification_method="Confirm container cannot access the host Docker daemon.",
                )
            )
        if PUBLIC_DB_PORT_RE.search(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-008", rel, lineno, "public_db_port"),
                    rule_id="SEC-IAC-008",
                    category="iac_security",
                    severity=Severity.HIGH,
                    classification="verified_configuration_defect",
                    cwe="CWE-284",
                    owasp="A05:2021 Security Misconfiguration",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Database/cache port bound publicly on `0.0.0.0` in {rel}",
                    explanation="Exposing internal database ports on `0.0.0.0` makes them reachable from external network interfaces.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect port mapping at {rel}:L{lineno}.",
                    suggested_fix="Bind local development database ports to `127.0.0.1:<port>` or keep them on an internal Docker network.",
                    verification_method="Confirm database port is not exposed on `0.0.0.0`.",
                )
            )
    return findings


def _scan_terraform(rel: str, text: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    lines = text.splitlines()
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        if TF_PUBLIC_S3_RE.search(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-009", rel, lineno, "tf_public_s3"),
                    rule_id="SEC-IAC-009",
                    category="iac_security",
                    severity=Severity.CRITICAL,
                    classification="verified_configuration_defect",
                    cwe="CWE-284",
                    owasp="A01:2021 Broken Access Control",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Public S3 bucket ACL (`{stripped}`) in {rel}",
                    explanation="Setting S3 ACL to `public-read` or `public-read-write` exposes bucket objects to the public internet.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Set `acl = \"private\"` and enable `aws_s3_bucket_public_access_block`.",
                    verification_method="Run `terraform plan` and confirm S3 bucket blocks public access.",
                )
            )
        if TF_UNENCRYPTED_RE.search(stripped):
            findings.append(
                SecurityFinding(
                    finding_id=_iac_id("SEC-IAC-011", rel, lineno, "tf_unencrypted"),
                    rule_id="SEC-IAC-011",
                    category="iac_security",
                    severity=Severity.HIGH,
                    classification="verified_configuration_defect",
                    cwe="CWE-311",
                    owasp="A02:2021 Cryptographic Failures",
                    file_path=rel,
                    line_number=lineno,
                    title=f"Storage encryption explicitly disabled in {rel}",
                    explanation="Disabling encryption at rest leaves database/volume snapshots exposed if storage media or backups are accessed.",
                    evidence=f"L{lineno}: {stripped[:140]}",
                    reproduction=f"Inspect {rel}:L{lineno}.",
                    suggested_fix="Set `storage_encrypted = true` / `encrypted = true` with a KMS key.",
                    verification_method="Confirm encryption at rest is enabled in `terraform plan`.",
                )
            )

    # Check open 0.0.0.0/0 SSH (22) / RDP (3389) ingress blocks
    if "0.0.0.0/0" in text and re.search(r"\b(?:from_port|to_port)\s*=\s*(?:22|3389)\b", text):
        lineno = next((i for i, l in enumerate(lines, 1) if "0.0.0.0/0" in l), 1)
        findings.append(
            SecurityFinding(
                finding_id=_iac_id("SEC-IAC-010", rel, lineno, "tf_open_ssh_rdp"),
                rule_id="SEC-IAC-010",
                category="iac_security",
                severity=Severity.CRITICAL,
                classification="verified_configuration_defect",
                cwe="CWE-284",
                owasp="A05:2021 Security Misconfiguration",
                file_path=rel,
                line_number=lineno,
                title=f"Security group allows `0.0.0.0/0` ingress on SSH/RDP port (22/3389) in {rel}",
                explanation="Opening administrative ports 22 or 3389 to the entire internet invites automated brute-force and exploit attacks.",
                evidence=f"L{lineno}: `0.0.0.0/0` combined with port 22/3389 in {rel}",
                reproduction=f"Inspect ingress rule in {rel}:L{lineno}.",
                suggested_fix="Restrict `cidr_blocks` to trusted VPN/bastion IPs or use SSM Session Manager / IAP.",
                verification_method="Confirm `terraform plan` has no `0.0.0.0/0` ingress on ports 22 or 3389.",
            )
        )

    return findings


def run_iac_hardening_scan(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[SecurityFinding]:
    """Scan Dockerfiles, Docker Compose, Kubernetes YAML, and Terraform files."""
    findings: list[SecurityFinding] = []
    for f in inventory.files:
        if f.is_binary:
            continue
        rel = f.path.replace("\\", "/")
        name = Path(rel).name
        low_name = name.lower()
        text = text_cache.get(f.path, "")
        if not text:
            continue

        if low_name == "dockerfile" or low_name.startswith("dockerfile.") or low_name.endswith(".dockerfile"):
            findings.extend(_scan_dockerfile(rel, text))
        elif low_name.endswith(".tf"):
            findings.extend(_scan_terraform(rel, text))
        elif low_name.endswith((".yml", ".yaml")):
            if (
                "compose" in low_name
                or "apiVersion:" in text
                or "services:" in text
            ) and not rel.startswith(".github/workflows/"):
                findings.extend(_scan_compose_or_k8s_yaml(rel, text))

    return findings
