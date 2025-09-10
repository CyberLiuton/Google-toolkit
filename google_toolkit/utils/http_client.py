
import requests
import random
from .user_agents import USER_AGENTS

def get_session(use_tor=False, random_agent=False, custom_headers=None, cookie=None):
    """Creates and configures a requests.Session object."""
    session = requests.Session()
    
    # Start with a default user agent
    user_agent = "Google-Toolkit/2.0"
    if random_agent:
        user_agent = random.choice(USER_AGENTS)
    
    session.headers.update({'User-Agent': user_agent})

    # Add custom headers, potentially overriding the User-Agent
    if custom_headers:
        session.headers.update(custom_headers)

    # Add the session cookie for authenticated scanning
    if cookie:
        session.headers.update({'Cookie': cookie})

    if use_tor:
        # Tor typically runs on port 9050
        proxies = {
            'http': 'socks5h://127.0.0.1:9050',
            'https': 'socks5h://127.0.0.1:9050'
        }
        session.proxies.update(proxies)
    
    return session
