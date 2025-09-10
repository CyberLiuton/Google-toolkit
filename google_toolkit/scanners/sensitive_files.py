import requests
from urllib.parse import urljoin
from google_toolkit.core.engine import BaseScanner

class SensitiveFileScanner(BaseScanner):
    """Scans for sensitive files on the target server."""

    def __init__(self, session):
        super().__init__(session)

    @property
    def name(self):
        return "Sensitive File Scanner"

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, url):
        """Scans for sensitive files and yields findings."""
        sensitive_files = [
            ".env",
            ".git/config",
            "docker-compose.yml",
            "config.json",
            "package.json",
            "id_rsa",
            "id_rsa.pub",
            "credentials.xml",
            "secrets.yml"
        ]

        for filename in sensitive_files:
            target_url = urljoin(url, filename)
            try:
                response = self.session.head(target_url, timeout=10, allow_redirects=False)
                if response.status_code == 200:
                    yield {
                        "type": "Sensitive File",
                        "url": target_url,
                        "message": f"Found sensitive file: {filename}"
                    }
            except requests.exceptions.RequestException:
                pass