from django.http import HttpResponse


def render_badge(label: str) -> str:
    return f"<span class='badge'>{label}</span>"


def badge_view(request):
    tag = request.GET["tag"]
    html_body = render_badge(tag)
    return HttpResponse(html_body)
