"""
/docs: a live pitch deck + technical documentation page.

DocsSettings  one row: is /docs public, and in which time window
DocSection    one block of the page (Markdown, draft + published copy, optional live data block)
DocVersion    every save of a section, so an admin can restore an older text
TeamMember    the team grid (photo stored resized, as JPEG bytes)
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class DocsSettings(models.Model):
    enabled = models.BooleanField(default=True, help_text="Master switch. Off = /docs shows 'Not available'.")
    start_at = models.DateTimeField(null=True, blank=True, help_text="Public from (empty = no start limit)")
    end_at = models.DateTimeField(null=True, blank=True, help_text="Public until (empty = no end limit)")
    product_name = models.CharField(max_length=80, default="scanX")
    tagline = models.CharField(max_length=200, default="")
    team_name = models.CharField(max_length=120, blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True, default="")

    class Meta:
        verbose_name = verbose_name_plural = "Docs settings"

    @classmethod
    def load(cls) -> "DocsSettings":
        obj = cls.objects.first()
        if obj is None:  # fresh database: create the default schedule + starting content
            from . import seed
            seed.apply(DocSection, cls)
            obj = cls.objects.first()
        return obj

    def state(self, now=None) -> str:
        """'live', 'off', 'scheduled' (opens later) or 'ended'."""
        now = now or timezone.now()
        if not self.enabled:
            return "off"
        if self.start_at and now < self.start_at:
            return "scheduled"
        if self.end_at and now > self.end_at:
            return "ended"
        return "live"

    def is_public(self, now=None) -> bool:
        return self.state(now) == "live"


class DocSection(models.Model):
    class Group(models.TextChoices):
        PITCH = "pitch", "Pitch deck"
        PRODUCT = "product", "Product"
        TECH = "tech", "Technical documentation"
        COMPANY = "company", "Team & changes"

    slug = models.SlugField(max_length=60, unique=True)
    title = models.CharField(max_length=120)
    group = models.CharField(max_length=10, choices=Group.choices, default=Group.TECH)
    order = models.PositiveIntegerField(default=0, db_index=True)
    visible = models.BooleanField(default=True)
    draft_body = models.TextField(blank=True, default="")
    published_body = models.TextField(blank=True, default="")
    # Name of a live data block from docs.live.BLOCKS shown under the text (empty = none)
    live_block = models.CharField(max_length=30, blank=True, default="")
    published_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True, default="")

    class Meta:
        ordering = ["order", "id"]

    def __str__(self):
        return self.title

    @property
    def has_unpublished_changes(self) -> bool:
        return self.draft_body != self.published_body


class DocVersion(models.Model):
    section = models.ForeignKey(DocSection, on_delete=models.CASCADE, related_name="versions")
    title = models.CharField(max_length=120)
    body = models.TextField(blank=True, default="")
    action = models.CharField(max_length=12, default="draft")  # draft | publish | restore
    created_by = models.CharField(max_length=150, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    KEEP = 30  # versions kept per section

    class Meta:
        ordering = ["-created_at", "-id"]


class TeamMember(models.Model):
    name = models.CharField(max_length=120)
    role = models.CharField(max_length=120)
    email = models.EmailField(blank=True, default="")
    linkedin = models.URLField(blank=True, default="", help_text="LinkedIn profile URL")
    github = models.URLField(blank=True, default="", help_text="GitHub profile URL")
    photo = models.BinaryField(null=True, blank=True, editable=True)  # JPEG, square, resized in the browser
    photo_updated_at = models.DateTimeField(null=True, blank=True)
    order = models.PositiveIntegerField(default=0, db_index=True)

    class Meta:
        ordering = ["order", "id"]

    def __str__(self):
        return self.name

    @property
    def initials(self) -> str:
        parts = [p for p in self.name.split() if p]
        return ("".join(p[0] for p in parts[:2]) or "?").upper()

    @property
    def avatar_hue(self) -> int:
        return sum(ord(c) for c in self.name) * 37 % 360
