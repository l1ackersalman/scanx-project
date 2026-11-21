from django.contrib import admin

from .models import DocSection, DocsSettings, DocVersion, TeamMember

admin.site.register(DocsSettings)
admin.site.register(TeamMember, list_display=("name", "role", "email", "order"))
admin.site.register(DocSection, list_display=("title", "group", "order", "visible", "live_block"))
admin.site.register(DocVersion, list_display=("section", "action", "created_by", "created_at"))
