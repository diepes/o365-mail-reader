import requests
import webbrowser
import urllib.parse
import http.server
import socketserver
import threading
import json
import os
from pathlib import Path
from dotenv import load_dotenv, find_dotenv

class OAuthFlow:
    def __init__(self, client_id, client_secret, redirect_uri, scopes, auth_url, token_url):
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes
        self.auth_url = auth_url
        self.token_url = token_url
        self.auth_code = None
        self.tokens = None
        self.refresh_token_file = Path("refresh_token.txt")

    def get_auth_code(self, dry_run=False):
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "response_mode": "query",
            "scope": self.scopes,
            "state": "1234"  # Anti-CSRF token
        }
        auth_uri = f"{self.auth_url}?{urllib.parse.urlencode(params)}"
        print(f"Opening browser for sign-in/consent: {auth_uri}")
        if not dry_run:
            webbrowser.open(auth_uri)

        code_holder = [None]
        expected_state = params["state"]

        class AuthHandler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                query = urllib.parse.urlparse(self.path).query
                params = urllib.parse.parse_qs(query)
                # Validate state for security
                if params.get("state", [""])[0] != expected_state:
                    self.send_response(400)
                    self.end_headers()
                    return
                if "code" in params:
                    code_holder[0] = params["code"][0]
                    self.send_response(200)
                    self.send_header("Content-type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body><h1>Success! You can close this window.</h1>"
                        b"<script>window.close();</script></body></html>"
                    )
                else:
                    self.send_response(400)
                    self.end_headers()

            def log_message(self, format, *args):
                pass  # Suppress logs

        def start_local_server():
            with socketserver.TCPServer(("", 8080), AuthHandler) as httpd:
                httpd.handle_request()  # Handle one request only

        server_thread = threading.Thread(target=start_local_server)
        server_thread.start()
        server_thread.join(timeout=60)  # Wait up to 1 min
        if not code_holder[0]:
            raise Exception("No auth code received—check redirect URI or manual copy.")
        self.auth_code = code_holder[0]

    def exchange_code_for_tokens(self):
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": self.auth_code,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
            "scope": self.scopes
        }
        response = requests.post(self.token_url, data=data)
        if response.status_code == 200:
            self.tokens = response.json()
            print("Tokens acquired successfully!")
            # Save refresh_token (no print for security)
            try:
                self.refresh_token_file.write_text(self.tokens["refresh_token"])
            except IOError as e:
                print(f"Warning: Could not save refresh token: {e}")
            return self.tokens
        else:
            raise Exception(f"Token exchange failed: {response.json()}")

    def refresh_access_token(self):
        try:
            refresh_token = self.refresh_token_file.read_text().strip()
            data = {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
                "scope": self.scopes
            }
            response = requests.post(self.token_url, data=data)
            if response.status_code == 200:
                self.tokens = response.json()
                # Update saved refresh_token if new one issued
                if "refresh_token" in self.tokens:
                    try:
                        self.refresh_token_file.write_text(self.tokens["refresh_token"])
                    except IOError as e:
                        print(f"Warning: Could not update refresh token: {e}")
                print("Access token refreshed successfully!")
                return self.tokens["access_token"]
            else:
                raise Exception(f"Refresh failed: {response.json()}")
        except (FileNotFoundError, IOError):
            raise Exception("No refresh token found. Run full auth first.")

    def get_access_token(self):
        """Helper to get current access token (refresh if needed)."""
        if not self.tokens or not self.tokens.get("access_token"):
            if self.refresh_token_file.exists():
                self.refresh_access_token()
            else:
                raise Exception("No tokens available. Run full auth first.")
        return self.tokens["access_token"]

    def list_mail_folders(self, user_email=None):
        """
        List all mail folders in a mailbox.

        Args:
            user_email (str): Email of the mailbox. Defaults to None (uses /me).

        Returns:
            dict: JSON response with folders.
        """
        access_token = self.get_access_token()
        headers = {"Authorization": f"Bearer {access_token}"}
        base_path = f"users/{user_email}/mailFolders" if user_email else "me/mailFolders"
        url = f"https://graph.microsoft.com/v1.0/{base_path}"
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            folders = response.json()["value"]
            print(f"Folders for {user_email or 'self'}: {[f['displayName'] for f in folders]}")
            return response.json()
        else:
            raise Exception(f"Failed to list folders: {response.status_code} - {response.json()}")

    def get_emails(self, user_email=None, folder_id="Inbox", top=10, select=None):
        """
        Read emails from a mailbox folder (self or shared).

        Args:
            user_email (str): Email of the mailbox (e.g., 'shared@domain.com'). Defaults to None (uses /me).
            folder_id (str): Folder name or ID (e.g., 'Inbox', 'SentItems'). Defaults to 'Inbox'.
            top (int): Number of emails to fetch (max 100). Defaults to 10.
            select (str or list): Comma-separated fields to return (e.g., 'subject,from,receivedDateTime').

        Returns:
            dict: JSON response from Graph API.
        """
        access_token = self.get_access_token()
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json"
        }
        base_path = f"users/{user_email}/mailFolders/{folder_id}/messages" if user_email else f"me/mailFolders/{folder_id}/messages"
        url = f"https://graph.microsoft.com/v1.0/{base_path}"
        params = {"$top": top}
        if select:
            if isinstance(select, list):
                params["$select"] = ",".join(select)
            else:
                params["$select"] = select
        response = requests.get(url, headers=headers, params=params)
        if response.status_code == 200:
            print(f"Successfully fetched {len(response.json()['value'])} emails from {folder_id} ({user_email or 'self'}).")
            return response.json()
        else:
            raise Exception(f"Failed to fetch emails: {response.status_code} - {response.json()}")

# Main execution
if __name__ == "__main__":
    # Load environment variables (tries .env or .env_secret)
    dotenv_path = find_dotenv(usecwd=True) or find_dotenv(".env_secret", usecwd=True)
    if dotenv_path:
        load_dotenv(dotenv_path)
        print(f".env file loaded from: {dotenv_path}")
    else:
        print("Warning: No .env file found. Set env vars manually.")

    # Configuration (loaded from .env)
    required_vars = ["TENANT_ID", "CLIENT_ID", "CLIENT_SECRET", "USER_EMAIL"]
    config = {var: os.getenv(var) for var in required_vars}
    if any(v is None for v in config.values()):
        raise ValueError(f"Missing required env vars: {set(required_vars) - set(k for k, v in config.items() if v)}")

    TENANT_ID = config["TENANT_ID"]
    CLIENT_ID = config["CLIENT_ID"]
    CLIENT_SECRET = config["CLIENT_SECRET"]
    USER_EMAIL = config["USER_EMAIL"]  # Assumed to be shared mailbox email
    REDIRECT_URI = "http://localhost:8080"  # Must match Azure config
    SCOPES = "https://graph.microsoft.com/Mail.Read offline_access"  # Add Mail.ReadBasic.All if needed for shared
    AUTH_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/authorize"
    TOKEN_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"

    flow = OAuthFlow(CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, SCOPES, AUTH_URL, TOKEN_URL)
    try:
        if flow.refresh_token_file.exists():
            access_token = flow.refresh_access_token()
        else:
            flow.get_auth_code()  # Set dry_run=True for testing without browser
            flow.exchange_code_for_tokens()
            access_token = flow.tokens["access_token"]

        # Test Graph call (using USER_EMAIL for shared mailbox)
        headers = {"Authorization": f"Bearer {access_token}"}
        response = requests.get(f"https://graph.microsoft.com/v1.0/users/{USER_EMAIL}/mailFolders", headers=headers)
        print(f"Mailbox test status: {response.status_code}")
        if response.status_code == 200:
            print("Success! Delegated access works.")
            print(json.dumps(response.json(), indent=2)[:200] + "...")  # Truncated
        else:
            print(response.json())

        # List folders and read emails (only if test succeeds)
        shared_email = USER_EMAIL
        flow.list_mail_folders(user_email=shared_email)
        emails = flow.get_emails(user_email=shared_email, folder_id="Inbox", top=5, select=["subject", "from", "receivedDateTime"])
        for email in emails["value"]:
            print(f"Subject: {email.get('subject', 'No Subject')}")
            print(f"From: {email['from']['emailAddress']['address']}")
            print(f"Received: {email['receivedDateTime']}")
            print("---")

    except Exception as e:
        print(f"Error: {e}")