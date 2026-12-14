import django.http


def greet_user(request):
    user = request.GET["user"]
    return django.http.HttpResponse(f"<p>Hello {user}</p>")
