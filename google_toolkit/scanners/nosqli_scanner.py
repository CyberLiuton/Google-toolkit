import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from google_toolkit.core.engine import BaseScanner

class NoSqliScanner(BaseScanner):
    """Scans for error-based NoSQLi vulnerabilities in URL parameters."""

    def __init__(self, session):
        super().__init__(session)
        self.payloads = ["'", '"', '[', ']', '{', '}', '\'', '"', '[$ne]', '[$gt]']
        self.error_messages = [
            "mongoerror",
            "uncaught exception: syntaxerror",
            "cast to objectid failed",
            "jsonobject",
            "bsonobject"
        ]

    @property
    def name(self):
        return "Error-Based NoSQLi Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans a URL for error-based NoSQLi vulnerabilities."""
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        if not query_params:
            return

        for param in query_params:
            original_value = query_params[param][0]
            for payload in self.payloads:
                test_value = original_value + payload
                test_params = query_params.copy()
                test_params[param] = [test_value]
                
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed_url._replace(query=new_query))

                try:
                    response = self.session.get(test_url, timeout=10)
                    for error in self.error_messages:
                        if error in response.text.lower():
                            yield {
                                "type": "NoSQL Injection (Error-Based)",
                                "url": test_url,
                                "message": f"Potential NoSQLi in parameter '{param}'. Found error: '{error}'"
                            }
                            break
                except requests.exceptions.RequestException:
                    pass