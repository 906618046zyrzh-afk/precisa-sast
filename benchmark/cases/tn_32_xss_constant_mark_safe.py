from django.http import HttpResponse
from django.utils.safestring import mark_safe


def banner_view(request):
    banner = mark_safe("<span>constant banner</span>")
    return HttpResponse(banner)
