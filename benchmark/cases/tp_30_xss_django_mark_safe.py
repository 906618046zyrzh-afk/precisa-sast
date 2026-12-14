from django.http import HttpResponse
from django.utils.safestring import mark_safe


def show_notice(request):
    msg = request.GET["msg"]
    safe_html = mark_safe("<b>" + msg + "</b>")
    return HttpResponse(safe_html)
