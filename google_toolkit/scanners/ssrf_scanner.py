import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from google_toolkit.core.engine import BaseScanner

class SsrfScanner(BaseScanner):
    """Scans for error-based SSRF vulnerabilities."""

    def __init__(self, session):
        super().__init__(session)
        self.payloads = [
            'http://127.0.0.1',
            'http://localhost',
            'http://169.254.169.254', # AWS metadata
            'http://metadata.google.internal/computeMetadata/v1/' # Google Cloud metadata
        ]
        self.error_messages = [
            "connection refused",
            "failed to connect",
            "could not resolve host",
            "no route to host",
            "ssrf",
            "server-side request forgery"
        ]

    @property
    def name(self):
        return "Error-Based SSRF Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans a URL for error-based SSRF vulnerabilities."""
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        if not query_params:
            return

        for param in query_params:
            original_value = query_params[param][0]
            for payload in self.payloads:
                test_params = query_params.copy()
                test_params[param] = [payload]
                
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed_url._replace(query=new_query))

                try:
                    response = self.session.get(test_url, timeout=10)
                    for error in self.error_messages:
                        if error in response.text.lower():
                            yield {
                                "type": "SSRF (Error-Based)",
                                "url": test_url,
                                "message": f"Potential SSRF in parameter '{param}'. Found error: '{error}'"
                            }
                            break
                except requests.exceptions.RequestException:
                    pass