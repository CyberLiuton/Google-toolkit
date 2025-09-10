import requests
import time
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from google_toolkit.core.engine import BaseScanner

class SqliScanner(BaseScanner):
    """Scans for Error-Based and Time-Based Blind SQLi vulnerabilities."""

    def __init__(self, session):
        super().__init__(session)
        self.error_payloads = [
            "'", '"', "');", "'--",
            "' OR 1=1-- ", '" OR 1=1-- ',
            "' OR '1'='1", '" OR "1"="1"',
            " AND 1=1", " AND 1=0",
            " UNION SELECT null, null, null-- "
        ]
        self.time_payloads = {
            " AND SLEEP(5)": 5,
            " OR SLEEP(5)": 5,
            "-SLEEP(5)": 5,
            ");SLEEP(5)": 5
        }
        self.error_messages = [
            "you have an error in your sql syntax", "unclosed quotation mark",
            "invalid input syntax for type", "ora-00917: missing comma",
            "warning: mysql_fetch_array()", "sql command not properly ended",
            "unknown column", "syntax error"
        ]

    @property
    def name(self):
        return "SQLi Scanner (Error-Based & Time-Based)"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans a URL for SQLi vulnerabilities."""
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        if not query_params:
            return

        for param in query_params:
            original_value = query_params[param][0]
            found_error_based = False

            # 1. Check for error-based SQLi
            for payload in self.error_payloads:
                test_params = query_params.copy()
                test_params[param] = [original_value + payload]
                test_url = urlunparse(parsed_url._replace(query=urlencode(test_params, doseq=True)))
                try:
                    response = self.session.get(test_url, timeout=10)
                    for error in self.error_messages:
                        if error in response.text.lower():
                            yield {
                                "type": "SQL Injection (Error-Based)",
                                "url": test_url,
                                "message": f"Potential SQLi in parameter '{param}'. Found error: '{error}'"
                            }
                            found_error_based = True
                            break
                    if found_error_based: break
                except requests.exceptions.RequestException: pass
            
            if found_error_based: continue

            # 2. If no error, check for time-based blind SQLi
            for payload, sleep_time in self.time_payloads.items():
                test_params = query_params.copy()
                test_params[param] = [original_value + payload]
                test_url = urlunparse(parsed_url._replace(query=urlencode(test_params, doseq=True)))
                try:
                    start_time = time.time()
                    response = self.session.get(test_url, timeout=sleep_time + 5)
                    end_time = time.time()
                    duration = end_time - start_time

                    if duration >= sleep_time:
                        yield {
                            "type": "SQL Injection (Time-Based Blind)",
                            "url": test_url,
                            "message": f"Potential Blind SQLi in parameter '{param}'. Response delayed by {duration:.2f} seconds."
                        }
                        break # Move to the next parameter
                except requests.exceptions.RequestException:
                    pass