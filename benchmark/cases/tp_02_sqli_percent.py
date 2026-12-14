import sqlite3
from django.http import JsonResponse

conn = sqlite3.connect("catalog.db", check_same_thread=False)


def search_items(request):
    term = request.GET["q"]
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM items WHERE title LIKE '%%%s%%'" % term)
    rows = cur.fetchall()
    return JsonResponse({"items": rows})
