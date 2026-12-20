"""Loopback TLS termination for the shared portal and host API."""
import os
import re
import subprocess
import time
import socket
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def ingress(directory, upstream, address):
    host, port = address.rsplit(":", 1)
    assert host == "127.0.0.1" and upstream.startswith("http://127.0.0.1:")
    cert, key = os.environ["LAB_TEST_WEB_CERT"], os.environ["LAB_TEST_WEB_KEY"]
    nginx = os.getenv("LAB_NGINX", "nginx")
    version = subprocess.check_output([nginx, "-v"], stderr=subprocess.STDOUT, text=True)
    modern = tuple(map(int, re.search(r"/(\d+\.\d+\.\d+)", version)[1].split("."))) >= (1, 25, 1)
    tls = "ssl; http2 on;" if modern else "ssl http2;"
    conf = Path(directory) / "nginx.conf"
    conf.write_text(f"""
daemon off;
worker_processes 1;
pid {directory}/nginx.pid;
error_log stderr error;
events {{}}
http {{
    access_log off;
    client_body_temp_path {directory}/client;
    proxy_temp_path {directory}/proxy;
    fastcgi_temp_path {directory}/fastcgi;
    scgi_temp_path {directory}/scgi;
    uwsgi_temp_path {directory}/uwsgi;
    server {{
        listen {address} {tls}
        ssl_certificate {cert};
        ssl_certificate_key {key};
        location / {{
            proxy_pass {upstream};
            proxy_set_header Host $http_host;
            proxy_set_header X-Lab-Public-Base-Path /;
        }}
    }}
}}
""")
    proc = subprocess.Popen([nginx, "-p", directory, "-c", str(conf)])
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Test gateway exited")
            try:
                with socket.create_connection((host, int(port)), timeout=1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError("Test gateway failed to start")
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=10)
