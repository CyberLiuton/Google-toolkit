import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from collections import deque

class Crawler:
    """A recursive crawler to discover links and forms on a website."""

    def __init__(self, base_url, session, depth=1):
        self.base_url = base_url
        self.domain_name = urlparse(base_url).netloc
        self.session = session
        self.depth = depth

    def fetch_url(self, url):
        """Fetches a single URL and returns its content."""
        try:
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            return response.text
        except requests.exceptions.RequestException as e:
            return None

    def discover_links(self, html_content, page_url):
        """Discovers all internal links on a page."""
        soup = BeautifulSoup(html_content, 'html.parser')
        links = set()
        for a_tag in soup.find_all('a', href=True):
            href = a_tag['href']
            url = urljoin(page_url, href)
            if self.is_internal(url):
                links.add(url)
        return list(links)

    def discover_forms(self, html_content, page_url):
        """Discovers all forms on a page."""
        soup = BeautifulSoup(html_content, 'html.parser')
        forms = []
        for form_tag in soup.find_all('form'):
            action = form_tag.get('action')
            method = form_tag.get('method', 'get').lower()
            form_url = urljoin(page_url, action)
            
            inputs = []
            for input_tag in form_tag.find_all(['input', 'textarea', 'select']):
                name = input_tag.get('name')
                input_type = input_tag.get('type', 'text')
                if name:
                    inputs.append({'name': name, 'type': input_type})
            
            forms.append({'url': form_url, 'method': method, 'inputs': inputs})
        return forms

    def is_internal(self, url):
        """Checks if a URL is internal to the base domain."""
        return urlparse(url).netloc == self.domain_name

    def crawl(self):
        """Performs a recursive crawl up to the specified depth."""
        print(f"Starting recursive crawl on {self.base_url} up to depth {self.depth}...")
        
        visited_urls = set()
        all_links = set([self.base_url])
        all_forms = []
        
        queue = deque([(self.base_url, 0)])

        while queue:
            current_url, current_depth = queue.popleft()

            if current_url in visited_urls or current_depth >= self.depth:
                continue

            print(f"  Crawling [Depth: {current_depth}]: {current_url}")
            visited_urls.add(current_url)
            html_content = self.fetch_url(current_url)

            if html_content:
                # Discover forms on the current page
                forms_on_page = self.discover_forms(html_content, current_url)
                all_forms.extend(forms_on_page)

                # Discover links for the next level
                if current_depth < self.depth:
                    links_on_page = self.discover_links(html_content, current_url)
                    for link in links_on_page:
                        if link not in visited_urls:
                            all_links.add(link)
                            queue.append((link, current_depth + 1))

        return {"links": list(all_links), "forms": all_forms}