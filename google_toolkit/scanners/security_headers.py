
import requests
from google_toolkit.core.engine import BaseScanner

class SecurityHeaderScanner(BaseScanner):
    """Scans for missing security headers."""

    def __init__(self, session):
        super().__init__(session)

    @property
    def name(self):
        return "Security Header Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans for missing security headers and yields findings."""
        recommended_headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=()"
        }

        try:
            response = self.session.head(url, timeout=10, allow_redirects=True)
            headers = response.headers

            for header, example in recommended_headers.items():
                if header not in headers:
                    yield {
                        "type": "Missing Security Header",
                        "url": url,
                        "message": f"Missing security header: {header}. Recommended value: {example}"
                    }
        except requests.exceptions.RequestException:
            pass
