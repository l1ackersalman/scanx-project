from django.urls import path

from . import views

app_name = "docs"

urlpatterns = [
    path("", views.docs_page, name="page"),
    path("export.md", views.docs_markdown, name="export_md"),
    path("export.pdf", views.docs_pdf, name="export_pdf"),
    path("team/<int:member_id>.jpg", views.team_photo, name="team_photo"),
    path("admin/login/", views.admin_login, name="login"),
    path("admin/logout/", views.admin_logout, name="logout"),
    path("admin/", views.admin_home, name="admin"),
    path("admin/visibility/", views.admin_visibility, name="visibility"),
    path("admin/reorder/<str:what>/", views.admin_reorder, name="reorder"),
    path("admin/preview/", views.admin_preview, name="preview"),
    path("admin/sections/new/", views.admin_section_new, name="section_new"),
    path("admin/sections/<int:section_id>/", views.admin_section_edit, name="section_edit"),
    path("admin/sections/<int:section_id>/delete/", views.admin_section_delete, name="section_delete"),
    path("admin/sections/<int:section_id>/restore/<int:version_id>/", views.admin_section_restore,
         name="section_restore"),
    path("admin/team/add/", views.admin_team_save, name="team_add"),
    path("admin/team/<int:member_id>/", views.admin_team_save, name="team_save"),
    path("admin/team/<int:member_id>/delete/", views.admin_team_delete, name="team_delete"),
]
