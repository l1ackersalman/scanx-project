"""
scanX Scanner Models

Defines the Scan model for tracking reconnaissance scans.
"""
import uuid
from django.db import models
from django.utils import timezone

from core.validators import validate_domain


class Scan(models.Model):
    """
    Represents a single reconnaissance scan of a target domain.
    """

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"
        CANCELLED = "cancelled", "Cancelled"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    domain = models.CharField(max_length=253, validators=[validate_domain])
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )

    # Output directory relative to SCANX_DATA_DIR
    output_dir = models.CharField(max_length=512, blank=True, default="")

    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Error tracking
    error_message = models.TextField(blank=True, default="")

    # Authorization tracking
    authorized = models.BooleanField(default=False)
    authorized_by = models.CharField(max_length=255, blank=True, default="")

    # Program association
    program = models.ForeignKey(
        'scanner.Program',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='scans',
    )

    # Set when the scan was started by a scheduled monitor (feature: monitoring)
    monitor = models.ForeignKey(
        'scanner.Monitor', null=True, blank=True, on_delete=models.SET_NULL, related_name='scans',
    )

    # Screenshots of live hosts: "" | queued | running | done | failed
    screenshot_status = models.CharField(max_length=10, blank=True, default="", db_index=True)
    # [{"url": ..., "file": "<n>.png", "title": ...}] - files in <data>/<scan>/screenshots/
    screenshots = models.JSONField(default=list, blank=True)

    # Scan metadata (populated after completion)
    total_subdomains = models.IntegerField(null=True, blank=True)
    live_subdomains = models.IntegerField(null=True, blank=True)
    http_success = models.IntegerField(null=True, blank=True)
    http_failed = models.IntegerField(null=True, blank=True)
    httpx_results = models.JSONField(null=True, blank=True, default=None)

    # Deduplication: subdomains in this scan not seen in previous scans of same domain
    new_subdomains = models.IntegerField(default=0, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status", "-created_at"]),
            models.Index(fields=["domain", "-created_at"]),
        ]

    def __str__(self):
        return f"Scan({self.domain[:50]} - {self.status})"

    @property
    def is_terminal(self) -> bool:
        """Check if scan is in a terminal state."""
        return self.status in (self.Status.COMPLETED, self.Status.FAILED, self.Status.CANCELLED)

    @property
    def duration_seconds(self) -> int | None:
        """Get scan duration in seconds if completed."""
        if self.started_at and self.completed_at:
            return int((self.completed_at - self.started_at).total_seconds())
        return None

    @property
    def duration_display(self) -> str:
        """Get human-readable duration (s/m/h)."""
        seconds = self.duration_seconds
        if not seconds:
            return "—"
        if seconds >= 3600:
            return f"{seconds // 3600}h"
        if seconds >= 60:
            return f"{seconds // 60}m"
        return f"{seconds}s"

    def mark_running(self, output_dir: str = ""):
        """Mark scan as running."""
        self.status = self.Status.RUNNING
        self.started_at = timezone.now()
        if output_dir:
            self.output_dir = output_dir
        self.save(update_fields=["status", "started_at", "output_dir"])

    def mark_completed(self, **stats):
        """Mark scan as completed with optional statistics."""
        self.status = self.Status.COMPLETED
        self.completed_at = timezone.now()
        for key, value in stats.items():
            if hasattr(self, key):
                setattr(self, key, value)
        self.save()

    def mark_failed(self, error: str):
        """Mark scan as failed with error message."""
        self.status = self.Status.FAILED
        self.completed_at = timezone.now()
        self.error_message = error
        self.save(update_fields=["status", "completed_at", "error_message"])

    def mark_cancelled(self):
        """Mark scan as cancelled."""
        self.status = self.Status.CANCELLED
        self.completed_at = timezone.now()
        self.error_message = "Scan cancelled by user"
        self.save(update_fields=["status", "completed_at", "error_message"])


class DiscoveredSubdomain(models.Model):
    """
    Tracks every unique subdomain discovered across all scans.
    Used for accurate global deduplicated counts on /docs.
    """
    domain = models.CharField(max_length=253, db_index=True)
    subdomain = models.CharField(max_length=253, db_index=True)
    first_seen_scan = models.ForeignKey(
        'scanner.Scan', null=True, blank=True, on_delete=models.SET_NULL, related_name='first_seen_subdomains'
    )
    first_seen_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)
    scan_count = models.PositiveIntegerField(default=1)
    is_live = models.BooleanField(default=False)
    last_status_code = models.IntegerField(null=True, blank=True)

    class Meta:
        unique_together = [["domain", "subdomain"]]
        indexes = [
            models.Index(fields=["domain", "-first_seen_at"]),
            models.Index(fields=["domain", "is_live"]),
        ]
        ordering = ["-first_seen_at"]

    def __str__(self):
        return f"{self.subdomain} ({self.domain})"

    @classmethod
    def upsert_from_scan(cls, scan: "Scan", httpx_results: list[dict], alldomains: list[str]) -> tuple[int, int]:
        """
        Upsert discovered subdomains from a completed scan.
        Returns (new_count, updated_live_count).
        """
        new_count = 0
        updated_live = 0

        # Normalize httpx URLs to bare hostnames for matching
        def _normalize(url: str) -> str:
            """Extract hostname from URL, or return as-is if already a hostname."""
            if not url:
                return ""
            if "://" in url:
                from urllib.parse import urlparse
                return urlparse(url).hostname or url
            return url

        # Build set of live subdomains from httpx results (normalized to hostname)
        live_subdomains = set()
        status_by_subdomain = {}
        for r in httpx_results or []:
            url = r.get("url") or scan.domain
            if url:
                host = _normalize(url)
                if host:
                    live_subdomains.add(host)
                    status_code = r.get("status")
                    if status_code:
                        try:
                            status_by_subdomain[host] = int(status_code)
                        except (ValueError, TypeError):
                            pass

        # Also normalize alldomains to bare hostnames
        normalized_alldomains = [_normalize(d) for d in alldomains if d]

        for subdomain in normalized_alldomains:
            obj, created = cls.objects.get_or_create(
                domain=scan.domain,
                subdomain=subdomain,
                defaults={
                    "first_seen_scan": scan,
                    "is_live": subdomain in live_subdomains,
                    "last_status_code": status_by_subdomain.get(subdomain),
                },
            )
            if created:
                new_count += 1
            else:
                obj.scan_count += 1
                was_live = obj.is_live
                # Only set is_live=True when found live; never revert to False
                if subdomain in live_subdomains:
                    obj.is_live = True
                obj.last_status_code = status_by_subdomain.get(subdomain, obj.last_status_code)
                if obj.is_live and not was_live:
                    updated_live += 1
                obj.save(update_fields=["scan_count", "last_seen_at", "is_live", "last_status_code"])

        return new_count, updated_live

    @classmethod
    def get_unique_stats(cls, domain: str = None) -> dict:
        """Get global or per-domain unique subdomain statistics."""
        qs = cls.objects.all()
        if domain:
            qs = qs.filter(domain=domain)
        total = qs.count()
        live = qs.filter(is_live=True).count()
        http_2xx = qs.filter(last_status_code__gte=200, last_status_code__lt=300).count()
        http_failed = qs.filter(is_live=True).exclude(last_status_code__gte=200, last_status_code__lt=300).count()
        return {
            "total_unique_subdomains": total,
            "unique_live_subdomains": live,
            "unique_http_success": http_2xx,
            "unique_http_failed": http_failed,
        }


class Program(models.Model):
    """
    Authorized target organization for reconnaissance.
    """

    class OrganizationType(models.TextChoices):
        FINTECH = "fintech", "Fintech"
        AGRICULTURE = "agriculture", "Agriculture"
        RESEARCH = "research", "Research"
        EDUCATION = "education", "Education"
        HEALTHCARE = "healthcare", "Healthcare"
        GOVERNMENT = "government", "Government"
        RETAIL = "retail", "Retail"
        MANUFACTURING = "manufacturing", "Manufacturing"
        TECHNOLOGY = "technology", "Technology"
        ENERGY = "energy", "Energy"
        TELECOMMUNICATIONS = "telecommunications", "Telecommunications"
        TRANSPORTATION = "transportation", "Transportation"
        MEDIA = "media", "Media"
        HOSPITALITY = "hospitality", "Hospitality"
        REAL_ESTATE = "real_estate", "Real Estate"
        CONSULTING = "consulting", "Consulting"
        NON_PROFIT = "non_profit", "Non-Profit"
        OTHER = "other", "Other"

    name = models.CharField(max_length=255, help_text="Authorized target domain or organization name")
    description = models.TextField(blank=True, default="", help_text="Organization description (e.g. Let it empty for future)")
    organization_type = models.CharField(max_length=50, choices=OrganizationType.choices, default=OrganizationType.OTHER)
    created_at = models.DateTimeField(auto_now_add=True)
    # Scope rules, one pattern per line: "example.com" (domain + subdomains),
    # "*.example.com" (subdomains only), "api.example.com" (that host + its subdomains).
    scope_include = models.TextField(blank=True, default="")
    scope_exclude = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization_type"]),
        ]

    def __str__(self):
        return f"{self.name}"


class Monitor(models.Model):
    """Re-scan a domain on a schedule; the AI explains changes and alerts on new risks."""

    class Frequency(models.TextChoices):
        DAILY = "daily", "Daily"
        WEEKLY = "weekly", "Weekly"

    program = models.ForeignKey(Program, on_delete=models.CASCADE, related_name="monitors")
    domain = models.CharField(max_length=253, validators=[validate_domain])
    frequency = models.CharField(max_length=10, choices=Frequency.choices, default=Frequency.WEEKLY)
    enabled = models.BooleanField(default=True)
    next_run_at = models.DateTimeField(db_index=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    # Optional alert: Slack/Discord/generic JSON webhook, only https to public hosts
    webhook_url = models.URLField(max_length=500, blank=True, default="")
    alert_min_risk = models.CharField(max_length=10, default="high")  # critical | high | medium
    last_alert_at = models.DateTimeField(null=True, blank=True)
    last_alert_status = models.CharField(max_length=200, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["domain"]

    def __str__(self):
        return f"{self.domain} ({self.frequency})"

    @property
    def interval(self):
        from datetime import timedelta
        return timedelta(days=1 if self.frequency == self.Frequency.DAILY else 7)


class VulnScan(models.Model):
    """A nuclei vulnerability check of a completed scan's live hosts (active testing)."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="vulnscans")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.QUEUED, db_index=True)
    # [{"template", "name", "severity", "host", "matched_at", "description", "reference": [...]}]
    findings = models.JSONField(default=list, blank=True)
    targets = models.IntegerField(default=0)
    error_message = models.TextField(blank=True, default="")
    authorized_confirmed = models.BooleanField(default=False)
    requested_from = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    @property
    def severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings or []:
            sev = str(f.get("severity", "")).lower()
            if sev in counts:
                counts[sev] += 1
        return counts


class Finding(models.Model):
    """
    One security finding from any check (CVE, email, TLS, takeover, history,
    ports, JavaScript, nuclei), with a triage status that people manage.
    """

    class Source(models.TextChoices):
        CVE = "cve", "Known CVE"
        EMAIL = "email", "Email security"
        TLS = "tls", "TLS certificate"
        TAKEOVER = "takeover", "Subdomain takeover"
        HISTORY = "history", "Archived URL"
        PORTS = "ports", "Open port"
        JS = "js", "JavaScript"
        NUCLEI = "nuclei", "Vulnerability check"

    class Severity(models.TextChoices):
        CRITICAL = "critical", "Critical"
        HIGH = "high", "High"
        MEDIUM = "medium", "Medium"
        LOW = "low", "Low"
        INFO = "info", "Info"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        ACCEPTED = "accepted", "Accepted risk"
        FALSE_POSITIVE = "false_positive", "False positive"
        FIXED = "fixed", "Fixed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="findings")
    source = models.CharField(max_length=12, choices=Source.choices, db_index=True)
    severity = models.CharField(max_length=10, choices=Severity.choices, db_index=True)
    title = models.CharField(max_length=300)
    host = models.CharField(max_length=500, blank=True, default="")
    detail = models.TextField(blank=True, default="")
    evidence = models.JSONField(default=dict, blank=True)
    reference = models.URLField(max_length=500, blank=True, default="")
    owasp = models.CharField(max_length=40, blank=True, default="")  # e.g. "A06:2021 Vulnerable Components"
    cvss = models.FloatField(null=True, blank=True)
    epss = models.FloatField(null=True, blank=True)  # probability of exploitation in 30 days (0..1)
    kev = models.BooleanField(default=False)          # in CISA Known Exploited Vulnerabilities
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.OPEN, db_index=True)
    notes = models.TextField(blank=True, default="")
    fingerprint = models.CharField(max_length=200)    # stable key: same issue → same row on re-check
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at"]
        constraints = [models.UniqueConstraint(fields=["scan", "fingerprint"], name="uniq_finding_per_scan")]
        indexes = [models.Index(fields=["scan", "severity"]), models.Index(fields=["status", "severity"])]

    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def __str__(self):
        return f"[{self.severity}] {self.title}"


class CheckRun(models.Model):
    """A batch of checks on a scan: passive (automatic) or active (ports / JavaScript)."""

    class Kind(models.TextChoices):
        PASSIVE = "passive", "Passive checks"
        PORTS = "ports", "Port scan"
        JS = "js", "JavaScript analysis"

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="checkruns")
    kind = models.CharField(max_length=10, choices=Kind.choices)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.QUEUED, db_index=True)
    detail = models.JSONField(default=dict, blank=True)  # per-check notes, e.g. {"cve": "12 CVEs on 3 products"}
    error_message = models.TextField(blank=True, default="")
    authorized_confirmed = models.BooleanField(default=False)
    requested_from = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]


class CveCache(models.Model):
    """Cached public vulnerability data (NVD by CPE, EPSS by CVE) to respect rate limits."""

    key = models.CharField(max_length=300, unique=True)
    data = models.JSONField(default=dict)
    fetched_at = models.DateTimeField(auto_now=True)


class ChatThread(models.Model):
    """A conversation with the built-in AI across all scan data (one per browser session)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)


class ChatMessage(models.Model):
    class Role(models.TextChoices):
        USER = "user", "You"
        ASSISTANT = "assistant", "AI"

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        ANSWERING = "answering", "Answering"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"

    thread = models.ForeignKey(ChatThread, on_delete=models.CASCADE, related_name="messages")
    role = models.CharField(max_length=10, choices=Role.choices)
    content = models.TextField(blank=True, default="")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.DONE, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]


class McpToken(models.Model):
    """
    Access token an AI agent uses to call the scanX MCP endpoint.

    Scoped to one organization: the agent only sees that organization's scans
    and can only save reports for them. Only a SHA-256 hash is stored; the
    plaintext is shown once, when the user clicks Connect.
    """

    program = models.ForeignKey(
        Program, on_delete=models.CASCADE, related_name="mcp_tokens",
    )
    label = models.CharField(max_length=100, default="AI agent")
    token_hash = models.CharField(max_length=64, unique=True)
    prefix = models.CharField(max_length=16)  # first chars, for display only
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.label} ({self.prefix}…) → {self.program}"

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


class Report(models.Model):
    """
    AI-generated analysis reports for scans.
    """
    
    class ReportType(models.TextChoices):
        ATTACK_SURFACE = "attack_surface", "Attack Surface Analysis"
        VULNERABILITY = "vulnerability", "Vulnerability Assessment"
        TECHNOLOGY_EXPOSURE = "technology_exposure", "Technology Exposure"
        ATTACK_VECTOR = "attack_vector", "Attack Vector Analysis"
        CHANGE_ANALYSIS = "change_analysis", "Change Analysis"
        CUSTOM = "custom", "Custom Analysis"

    class Risk(models.TextChoices):
        CRITICAL = "critical", "Critical"
        HIGH = "high", "High"
        MEDIUM = "medium", "Medium"
        LOW = "low", "Low"
        NONE = "none", "No findings"
    
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        GENERATING = "generating", "Generating"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    class Source(models.TextChoices):
        BUILTIN_AI = "builtin_ai", "scanX AI"
        MCP = "mcp", "AI agent (MCP)"
        API = "api", "AI agent (REST API)"
        OTHER = "other", "Other"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Which of the three AI paths produced the report (used for limits and display)
    source = models.CharField(max_length=20, choices=Source.choices, default=Source.OTHER, db_index=True)
    scan = models.ForeignKey(
        Scan,
        on_delete=models.CASCADE,
        related_name='reports',
    )
    report_type = models.CharField(
        max_length=50,
        choices=ReportType.choices,
        default=ReportType.ATTACK_SURFACE,
    )
    title = models.CharField(max_length=255)
    summary = models.TextField(blank=True, default="")
    content = models.TextField(blank=True, default="")  # Markdown content
    findings = models.JSONField(default=dict, blank=True)  # Structured findings
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.GENERATING,
        db_index=True,
    )
    generated_by = models.CharField(max_length=100, default="MCP Agent")  # AI agent identifier
    # Live steps of the built-in AI while it works: [{"at": seconds, "text": "..."}]
    progress = models.JSONField(default=list, blank=True)
    # Highest severity in findings.attack_vectors, kept in sync on save ("" = not assessed)
    risk_level = models.CharField(max_length=10, choices=Risk.choices, blank=True, default="", db_index=True)

    def save(self, *args, **kwargs):
        from .risk import risk_summary
        self.risk_level = risk_summary(self.findings)["level"] if self.status == self.Status.COMPLETED else ""
        if "update_fields" in kwargs and kwargs["update_fields"] is not None:
            kwargs["update_fields"] = set(kwargs["update_fields"]) | {"risk_level"}
        super().save(*args, **kwargs)

    @property
    def risk(self) -> dict:
        from .risk import risk_summary
        return risk_summary(self.findings)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["scan", "-created_at"]),
            models.Index(fields=["status", "-created_at"]),
        ]
    
    def __str__(self):
        return f"{self.title} ({self.get_report_type_display()})"
    
    def mark_completed(self, content: str, findings: dict = None):
        self.status = self.Status.COMPLETED
        self.completed_at = timezone.now()
        self.content = content
        if findings:
            self.findings = findings
        self.save()
    
    def mark_failed(self, error: str):
        self.status = self.Status.FAILED
        self.content = f"Generation failed: {error}"
        self.save()


class ReportQuestion(models.Model):
    """A follow-up question about a report, answered by the built-in AI."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        ANSWERING = "answering", "Answering"
        ANSWERED = "answered", "Answered"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    report = models.ForeignKey(Report, on_delete=models.CASCADE, related_name="questions")
    question = models.TextField()
    answer = models.TextField(blank=True, default="")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.QUEUED, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    answered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return self.question[:60]
