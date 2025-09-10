
import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from google_toolkit.core.engine import BaseScanner

class TemplateInjectionScanner(BaseScanner):
    """Scans for Server-Side Template Injection (SSTI) vulnerabilities."""

    def __init__(self, session):
        super().__init__(session)
        self.test_string = "gemini-ssti-7a8b6c5d"
        self.payloads = {
            # Common
            f'{{{{7*7}}}}': '49', # Jinja2, Twig
            f'${{7*7}}': '49', # Mako, JSP, Velocity
            f'<%= 7*7 %>': '49', # Ruby ERB
            f'#{{7*7}}': '49', # Ruby
            f'{{{{= 7*7}}}}': '49', # Go
            # Less Common
            f'<#assign x=7*7>${{x}}': '49', # Freemarker
            f'@(7*7)': '49', # Razor
            f'{{{{ "a".toUpperCase() }}}}': 'A', # Twig
            f'${{"{self.test_string}"}}': self.test_string, # Generic EL
            # Polyglot
            f'${{7*7}} {{{{7*7}}}} <%= 7*7 %>': '49 49 49',
        }

    @property
    def name(self):
        return "SSTI Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans a URL for SSTI vulnerabilities in its parameters."""
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        if not query_params:
            return

        for param in query_params:
            original_value = query_params[param][0]
            for payload, check_string in self.payloads.items():
                test_params = query_params.copy()
                test_params[param] = [payload]
                
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed_url._replace(query=new_query))

                try:
                    response = self.session.get(test_url, timeout=10)
                    if check_string in response.text:
                        yield {
                            "type": "SSTI (Server-Side Template Injection)",
                            "url": test_url,
                            "message": f"Potential SSTI in parameter '{param}' with payload: {payload}"
                        }
                        break
                except requests.exceptions.RequestException:
                    pass
