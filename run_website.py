#!/usr/bin/env python3
"""
Email Security Analyser - Local Website Runner
Starts a lightweight local HTTP server to bypass browser CORS / local file restrictions for ES modules,
and automatically opens the website in your browser.
"""

import os
import sys
import socket
import webbrowser
import time
from http.server import HTTPServer, SimpleHTTPRequestHandler

# Locate the Frontend directory regardless of where script was launched from
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))

if os.path.exists(os.path.join(CURRENT_DIR, "Frontend", "Website", "index.html")):
    FRONTEND_DIR = os.path.join(CURRENT_DIR, "Frontend")
elif os.path.exists(os.path.join(CURRENT_DIR, "Website", "index.html")):
    FRONTEND_DIR = CURRENT_DIR
elif os.path.exists(os.path.join(CURRENT_DIR, "index.html")) and os.path.exists(os.path.join(CURRENT_DIR, "..", "core")):
    FRONTEND_DIR = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
else:
    FRONTEND_DIR = os.path.join(CURRENT_DIR, "Frontend")

class WebsiteHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND_DIR, **kwargs)

    def do_GET(self):
        # Redirect root or folder requests directly to Website/index.html
        if self.path in ('', '/', '/Website', '/Website/'):
            self.send_response(302)
            self.send_header('Location', '/Website/index.html')
            self.end_headers()
            return
        return super().do_GET()

    def end_headers(self):
        # Prevent caching of JS modules during development and allow CORS
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
        super().end_headers()

    def log_message(self, format, *args):
        # Clean timestamped log
        if len(args) >= 3:
            sys.stdout.write(f"[{time.strftime('%H:%M:%S')}] {args[0]} {args[1]} -> {args[2]}\n")
        else:
            sys.stdout.write(f"[{time.strftime('%H:%M:%S')}] {format % args}\n")

def find_available_port(preferred_ports=(3000, 3001, 5000, 8000, 8088)):
    for port in preferred_ports:
        # Port 8080 is reserved for the Go backend
        if port == 8080:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('127.0.0.1', port))
                return port
        except OSError:
            continue
    # Fallback to any free port assigned by the OS
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def main():
    if not os.path.isdir(FRONTEND_DIR):
        print(f"Error: Could not locate Frontend directory at {FRONTEND_DIR}", file=sys.stderr)
        sys.exit(1)

    port = find_available_port()
    server_address = ('127.0.0.1', port)
    target_url = f"http://127.0.0.1:{port}/Website/index.html"

    print("=" * 64)
    print("  Email Security Analyser - Local Website Server")
    print("=" * 64)
    print(f" Serving directory : {FRONTEND_DIR}")
    print(f" Local URL         : {target_url}")
    print(f" Backend expected  : http://127.0.0.1:8080")
    print("-" * 64)
    print(" Opening website in your default browser...")
    print(" Press Ctrl+C to stop the server.")
    print("=" * 64)

    try:
        httpd = HTTPServer(server_address, WebsiteHandler)
    except Exception as e:
        print(f"Failed to bind server on 127.0.0.1:{port}: {e}", file=sys.stderr)
        sys.exit(1)

    # Automatically open browser
    try:
        webbrowser.open(target_url)
    except Exception as e:
        print(f"Notice: Could not automatically open browser ({e}). Please visit {target_url} manually.")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping website server. Goodbye!")
    finally:
        httpd.server_close()

if __name__ == "__main__":
    main()
