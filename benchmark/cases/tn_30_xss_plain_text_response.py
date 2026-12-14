from django.http import HttpResponse


def raw_text(request):
    raw = request.GET["raw"]
    return HttpResponse(raw, content_type="text/plain")
