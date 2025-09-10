import os
import importlib
from google_toolkit.core.crawler import Crawler
from google_toolkit.utils.colors import Colors
from google_toolkit.utils.http_client import get_session

class Engine:
    """The main scanning engine."""

    def __init__(self, target_url, scanners_to_run=None, use_tor=False, depth=1, random_agent=False, custom_headers=None, cookie=None):
        self.target_url = target_url
        self.session = get_session(use_tor, random_agent, custom_headers, cookie)
        self.crawler = Crawler(target_url, self.session, depth)
        self.scanners = self.load_scanners(self.session)
        self.findings = []

    def load_scanners(self, session):
        """Dynamically loads all scanner modules from the scanners directory."""
        scanners = []
        scanners_path = os.path.join(os.path.dirname(__file__), '../scanners')
        for filename in os.listdir(scanners_path):
            if filename.endswith('.py') and not filename.startswith('__'):
                module_name = f"google_toolkit.scanners.{filename[:-3]}"
                try:
                    module = importlib.import_module(module_name)
                    for item_name in dir(module):
                        item = getattr(module, item_name)
                        if isinstance(item, type) and issubclass(item, BaseScanner) and item is not BaseScanner:
                            scanners.append(item(session=session))
                except ImportError as e:
                    print(f"{Colors.red('[-]')} Error loading scanner {module_name}: {e}")
        return scanners

    def run(self):
        """Runs the scanning engine."""
        print(f"{Colors.green('[+]')} Starting scan on {self.target_url}")
        
        crawl_result = self.crawler.crawl()
        target_urls = crawl_result['links']
        target_forms = crawl_result['forms']

        for scanner in self.scanners:
            print(f"{Colors.blue('[*]')} Running scanner: {scanner.name}")
            if scanner.scanner_type == 'url':
                for url in set(target_urls):
                    for finding in scanner.scan(url):
                        self.findings.append(finding)
            elif scanner.scanner_type == 'form':
                if target_forms:
                    for finding in scanner.scan(target_forms):
                        self.findings.append(finding)

        self.print_findings()

    def print_findings(self):
        """Prints the findings to the console."""
        print(f"\n{Colors.green('[+]')} Scan complete. Findings:")
        if not self.findings:
            print(f"{Colors.green('[-]')} No vulnerabilities found.")
            return

        for finding in self.findings:
            print(f"{Colors.red('[!]')} {Colors.yellow(finding['type'])}: {finding['message']} at {Colors.blue(finding['url'])}")

    def save_report(self, filename):
        """Saves the findings to a file."""
        reports_dir = os.path.dirname(filename)
        if not os.path.exists(reports_dir) and reports_dir:
            os.makedirs(reports_dir)

        with open(filename, 'w') as f:
            f.write(f"Scan Report for {self.target_url}\n")
            f.write("=" * 40 + "\n")
            if not self.findings:
                f.write("No vulnerabilities found.\n")
                return

            for finding in self.findings:
                f.write(f"Type: {finding['type']}\n")
                f.write(f"URL: {finding['url']}\n")
                f.write(f"Message: {finding['message']}\n")
                f.write("-" * 40 + "\n")

class BaseScanner:
    """Abstract base class for all scanners."""
    def __init__(self, session):
        self.session = session

    @property
    def name(self):
        raise NotImplementedError

    @property
    def scanner_type(self):
        return 'url'

    def scan(self, target):
        """Yields findings."""
        raise NotImplementedError
