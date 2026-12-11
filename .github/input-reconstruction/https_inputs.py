"""HTTPS-only transport for disposable input acquisition, including redirects.

The default proxy and certificate trust remain in use. This module is a CI
preparation tool and is never included in the installed application.
"""

from __future__ import annotations

import runpy
import sys
import urllib.parse
import urllib.request


def validate_url(url):
    try:
        value = urllib.parse.urlsplit(url)
        valid = (
            value.scheme == "https"
            and bool(value.hostname)
            and value.port in (None, 443)
            and value.username is None
            and value.password is None
            and not value.fragment
        )
    except (TypeError, ValueError):
        valid = False
    if not valid:
        raise RuntimeError("Input URL refused")


class HTTPSRequests(urllib.request.BaseHandler):
    handler_order = 50

    def https_request(self, request):
        validate_url(request.full_url)
        return request

    http_request = https_request


class HTTPSRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        validate_url(url)
        return super().redirect_request(request, response, code, message, headers, url)


def install():
    # build_opener retains the normal ProxyHandler and HTTPSHandler. Do not
    # replace inherited proxy variables, certificate stores or TLS verification.
    opener = urllib.request.build_opener(HTTPSRequests(), HTTPSRedirects())
    urllib.request.install_opener(opener)
    return opener


def main():
    install()
    if len(sys.argv) < 2:
        raise RuntimeError("Owned input build script absent")
    sys.argv = sys.argv[1:]
    runpy.run_path(sys.argv[0], run_name="__main__")


if __name__ == "__main__":
    main()
