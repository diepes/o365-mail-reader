= o365 python email reader =

== Create a Azure AD APP ==

- Permissions Delegated or Application
  - Delegated required signed-in user, act on behlf of the user with their privileges
    - Delegated can have `Mail.Read` or `Mail.Read.All` to read all mailboxes the user has access to.
  - Probably need Application for standalone app reading email, with `Mail.Read`

- Limit permissions to least required (e.g., Mail.Read over Mail.Read.All).
- For shared mailboxes, use the shared email as {USER_EMAIL}; ensure Mail.Read.Shared if needed.

- Create the App Registration

      # Create app, AzureADMyOrg - single-tenant org acct.
      az ad app create --display-name "PythonMailboxAccessApp" --sign-in-audience AzureADMyOrg
      az ad sp create --id <appId>
      # Get SPN objectId
      az ad app credential reset --id <appId> --years 1 --append --query password -o tsv
      # Add Graph permissions Mail.Read
      az ad sp show --id 00000003-0000-0000-c000-000000000000 --query "appRoles[?starts_with(value, 'Mail.')].[value, id]" --output table
      # Add permission , Role for app or Scope for delegated
      az ad app permission add --api 00000003-0000-0000-c000-000000000000 ...


== Alternative approach ==

- use existing pyton wrapper for Graph, 
  - ```from office365.graph_client import GraphClient```
  - ```pip install office365-rest-python-client```
