
import argparse
import os
from google_toolkit.utils.colors import Colors
from google_toolkit.core.engine import Engine

def print_banner():
    """Prints the banner for the tool."""
    banner = """
    
    ██████╗ ██████╗  ██████╗  ██████╗ ██╗     ███████╗████████╗ ██████╗ ██╗  ██╗██╗████████╗
    ██╔════╝██╔═══██╗██╔════╝ ██╔════╝ ██║     ██╔════╝╚══██╔══╝██╔════╝ ██║  ██║██║╚══██╔══╝
    ██║  ███╗██║   ██║██║  ███╗██║  ███╗██║     █████╗     ██║   ██║  ███╗███████║██║   ██║   
    ██║   ██║██║   ██║██║   ██║██║   ██║██║     ██╔══╝     ██║   ██║   ██║██╔══██║██║   ██║   
    ╚██████╔╝╚██████╔╝╚██████╔╝╚██████╔╝███████╗███████╗   ██║   ╚██████╔╝██║  ██║██║   ██║   
     ╚═════╝  ╚═════╝  ╚═════╝  ╚═════╝ ╚══════╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝   
    """
    print(Colors.purple(banner))

def parse_headers_file(filepath):
    headers = {}
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
    except FileNotFoundError:
        print(f"{Colors.red('[-]')} Headers file not found: {filepath}")
    return headers

def main():
    """Main function to run the tool."""
    project_root = os.path.dirname(os.path.abspath(__file__))
    os.chdir(project_root)

    print_banner()

    parser = argparse.ArgumentParser(description=Colors.yellow("Google-Toolkit: A modular web vulnerability scanner."))
    parser.add_argument("-u", "--url", required=True, help="The target URL to scan.")
    parser.add_argument("-s", "--scanners", nargs='*', help="The scanners to run.")
    parser.add_argument("-o", "--output", help="The output file to save the report.")
    parser.add_argument("--depth", type=int, default=1, help="The depth for the recursive crawler.")
    # Auth options
    parser.add_argument("--cookie", help="The session cookie to use for authenticated scans (e.g., 'SESSIONID=xyz').")
    # Evasion options
    parser.add_argument("--tor", action="store_true", help="Route traffic through a local Tor proxy.")
    parser.add_argument("--random-agent", action="store_true", help="Use a random User-Agent for each request.")
    parser.add_argument("--custom-headers", help="Path to a file containing custom headers (format: 'Header: Value').")

    args = parser.parse_args()

    print(f"{Colors.green('[+]')} Target: {args.url}")
    print(f"{Colors.green('[+]')} Crawl Depth: {args.depth}")

    if args.scanners:
        print(f"{Colors.green('[+]')} Scanners: {', '.join(args.scanners)}")
    
    custom_headers = {}
    if args.custom_headers:
        custom_headers = parse_headers_file(args.custom_headers)
        print(f"{Colors.green('[+]')} Loaded {len(custom_headers)} custom headers.")

    if args.random_agent:
        print(f"{Colors.green('[+]')} Random User-Agent enabled.")

    if args.tor:
        print(f"{Colors.green('[+]')} Tor enabled.")
        
    if args.cookie:
        print(f"{Colors.green('[+]')} Using session cookie for authenticated scan.")

    engine = Engine(args.url, scanners_to_run=args.scanners, use_tor=args.tor, depth=args.depth, random_agent=args.random_agent, custom_headers=custom_headers, cookie=args.cookie)
    engine.run()

    if args.output:
        report_path = os.path.join(project_root, 'reports', args.output)
        engine.save_report(report_path)
        print(f"{Colors.green('[+]')} Report saved to {report_path}")

if __name__ == "__main__":
    main()
