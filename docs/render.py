"""Markdown → safe HTML for /docs (same allow-list as reports, plus code classes for Mermaid diagrams)."""
import markdown
import nh3

ALLOWED_TAGS = {
    "p", "br", "hr", "h3", "h4", "h5", "h6",
    "strong", "em", "b", "i", "del", "code", "pre", "blockquote",
    "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td", "a",
}
ALLOWED_ATTRIBUTES = {
    "a": {"href", "title"}, "th": {"align"}, "td": {"align"}, "ol": {"start"},
    "code": {"class"},  # "language-mermaid" → rendered as a diagram in the browser
}


def to_html(text: str) -> str:
    if not text:
        return ""
    # Section titles are <h2>; demote any # / ## in the body so the outline stays clean.
    html = markdown.markdown(str(text), extensions=["tables", "fenced_code", "sane_lists"])
    html = html.replace("<h1>", "<h3>").replace("</h1>", "</h3>").replace("<h2>", "<h3>").replace("</h2>", "</h3>")
    return nh3.clean(html, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRIBUTES,
                     url_schemes={"http", "https", "mailto"}, link_rel="noopener noreferrer nofollow")
