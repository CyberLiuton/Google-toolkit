import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from google_toolkit.core.engine import BaseScanner

class HtmlInjectionScanner(BaseScanner):
    """Scans for HTML injection vulnerabilities in URL parameters."""

    def __init__(self, session):
        super().__init__(session)
        self.test_string = "gemini-htmli-a4b8c1d5"
        self.payloads = [
            f'<h1 data-test="{self.test_string}">HTMLi</h1>',
            f'<b data-test="{self.test_string}">HTMLi</b>',
            f'<i data-test="{self.test_string}">HTMLi</i>'
        ]

    @property
    def name(self):
        return "HTML Injection Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans a URL for HTML injection vulnerabilities."""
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
                    if payload in response.text:
                        yield {
                            "type": "HTML Injection",
                            "url": test_url,
                            "message": f"Potential HTML Injection in parameter '{param}' with payload: {payload}"
                        }
                        break # Move to next param
                except requests.exceptions.RequestException:
                    pass