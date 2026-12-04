"""Lab Flask app: errors, a dependency that is down, a request slower than the worker timeout."""
import socket
import threading
import time

from flask import Flask

app = Flask(__name__)
_lock = threading.Lock()


def _load_cache():
    with _lock:
        time.sleep(10 ** 9)  # holds the lock forever


def _refresh():
    with _lock:  # waits forever
        pass


threading.Thread(target=_load_cache, name='cache-loader', daemon=True).start()
time.sleep(0.2)
threading.Thread(target=_refresh, name='cache-refresh', daemon=True).start()


@app.route('/')
def index():
    return 'ok'


@app.route('/order/<order_id>')
def order(order_id):
    raise ValueError(f'bad order id {order_id}')


@app.route('/stock')
def stock():
    socket.create_connection(('127.0.0.1', 5999), timeout=2)  # the "database" is down
    return 'never'


@app.route('/report')
def report():
    time.sleep(30)  # longer than the gunicorn timeout
    return 'late'
