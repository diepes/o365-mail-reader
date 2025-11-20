import requests
import webbrowser
import urllib.parse
import http.server
import socketserver
import threading
import json
import os
from dotenv import load_dotenv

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

    def get_auth_code(self):
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "response_mode": "query",
            "scope": self.scopes,
            "state": "1234"  # Anti-CSRF; check on return if needed
        }
        auth_uri = f"{self.auth_url}?{urllib.parse.urlencode(params)}"
        print(f"Opening browser for sign-in/consent: {auth_uri}")
        webbrowser.open(auth_uri)

        code_holder = [None]

        class AuthHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.code_holder = self.server.code_holder

            def do_GET(self):
                query = urllib.parse.urlparse(self.path).query
                params = urllib.parse.parse_qs(query)
                if "code" in params:
                    self.code_holder[0] = params["code"][0]
                    self.send_response(200)
                    self.send_header("Content-type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body><h1>Success! You can close this window.</h1><script>window.close();</script></body></html>")
                else:
                    self.send_response(400)
                    self.end_headers()

            def log_message(self, format, *args):
                pass  # Suppress logs

        def start_local_server():
            httpd = socketserver.TCPServer(("", 8080), AuthHandler)
            httpd.code_holder = code_holder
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
            print(f"Access Token: {self.tokens['access_token'][:20]}...")  # Truncated for security
            # Save refresh_token to file/DB for later use
            with open("refresh_token.txt", "w") as f:
                f.write(self.tokens["refresh_token"])
            return self.tokens
        else:
            raise Exception(f"Token exchange failed: {response.json()}")

    def refresh_access_token(self):
        try:
            with open("refresh_token.txt", "r") as f:
                refresh_token = f.read().strip()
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
                    with open("refresh_token.txt", "w") as f:
                        f.write(self.tokens["refresh_token"])
                print("Access token refreshed successfully!")
                return self.tokens["access_token"]
            else:
                raise Exception(f"Refresh failed: {response.json()}")
        except FileNotFoundError:
            raise Exception("No refresh token found. Run full auth first.")

    def get_access_token(self):
        """Helper to get current access token (refresh if needed)."""
        if not self.tokens or not self.tokens.get("access_token"):
            if os.path.exists("refresh_token.txt"):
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
        if user_email:
            base_path = f"users/{user_email}/mailFolders"
        else:
            base_path = "me/mailFolders"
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
            user_email (str): Email of the mailbox (e.g., 'shared@domain.com'). Defaults to None (uses /me for signed-in user).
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
        if user_email:
            base_path = f"users/{user_email}/mailFolders/{folder_id}/messages"
        else:
            base_path = f"me/mailFolders/{folder_id}/messages"
        url = f"https://graph.microsoft.com/v1.0/{base_path}"
        params = {"$top": top}
        if select:
            if isinstance(select, list):
                select = ",".join(select)
            params["$select"] = select

        response = requests.get(url, headers=headers, params=params)
        if response.status_code == 200:
            print(f"Successfully fetched {len(response.json()['value'])} emails from {folder_id} ({user_email or 'self'}).")
            return response.json()
        else:
            raise Exception(f"Failed to fetch emails: {response.status_code} - {response.json()}")
    
# Example usage (add this after acquiring access_token in main):
# emails = flow.get_emails(folder_id="Inbox", top=5, select=["subject", "from", "receivedDateTime"])
# for email in emails["value"]:
#     print(f"Subject: {email.get('subject', 'No Subject')}")
#     print(f"From: {email['from']['emailAddress']['address']}")
#     print(f"Received: {email['receivedDateTime']}")
#     print("---")


# Main execution
if __name__ == "__main__":
    # Load environment variables from .env_secret
    load_dotenv(".env_secret")
    # Configuration (loaded from .env_secret)
    TENANT_ID = os.getenv("TENANT_ID")
    CLIENT_ID = os.getenv("CLIENT_ID")
    CLIENT_SECRET = os.getenv("CLIENT_SECRET")
    USER_EMAIL = os.getenv("USER_EMAIL")
    REDIRECT_URI = "http://localhost:8080"  # Must match Azure config
    SCOPES = "https://graph.microsoft.com/Mail.Read offline_access"  # Mail.Read + refresh token
    AUTH_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/authorize"
    TOKEN_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"

    flow = OAuthFlow(CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, SCOPES, AUTH_URL, TOKEN_URL)
    try:
        if os.path.exists("refresh_token.txt"):
            access_token = flow.refresh_access_token()
        else:
            flow.get_auth_code()
            flow.exchange_code_for_tokens()
            access_token = flow.tokens["access_token"]

        # Test Graph call with delegated token (e.g., read own mailbox)
        headers = {"Authorization": f"Bearer {access_token}"}
        #response = requests.get("https://graph.microsoft.com/v1.0/me/mailFolders", headers=headers)
        response = requests.get(f"https://graph.microsoft.com/v1.0/users/{USER_EMAIL}/mailFolders", headers=headers)
        print(f"Mailbox test status: {response.status_code}")
        if response.status_code == 200:
            print("Success! Delegated access works.")
            print(json.dumps(response.json(), indent=2)[:200] + "...")  # Truncated
        else:
            print(response.json())
    except Exception as e:
        print(f"Error: {e}")

    # List folders for shared mailbox
    shared_email = USER_EMAIL  # Or load from env: os.getenv("SHARED_EMAIL")
    flow.list_mail_folders(user_email=shared_email)

    # Read 5 recent emails from Inbox
    emails = flow.get_emails(user_email=shared_email, folder_id="Inbox", top=5, select=["subject", "from", "receivedDateTime"])
    for email in emails["value"]:
        print(f"Subject: {email.get('subject', 'No Subject')}")
        print(f"From: {email['from']['emailAddress']['address']}")
        print(f"Received: {email['receivedDateTime']}")
        print("---")
