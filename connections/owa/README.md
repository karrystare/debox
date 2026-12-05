# Exchange mail (`owa` transport): manual acceptance

CI never touches a live mailbox: `tests/unit/test_owa_transport.py` runs a fake Graph
server in-process and a fake EWS account. Check a real tenant by hand before relying on it.

## Exchange Online (Microsoft Graph)

EWS is being retired in Exchange Online (disabled by default from October 2026, gone in
2027), so Exchange Online always uses `backend=graph`.

1. Register an app in Entra ID. For `auth=oauth_client`, grant the **application**
   permission `Mail.Read` (admin consent) and, ideally, limit it to the needed mailboxes
   with an application access policy. For `auth=oauth_device`, allow public client flows
   and grant the **delegated** `Mail.Read`.
2. Save a profile and bind its secret (the client secret; nothing for device sign-in):
   `debox vault add bank-mail --platform owa --param tenant_id=… --param client_id=…
   --param mailbox=reports@bank.example --param auth=oauth_client`, then `debox vault bind`.
3. `debox transfer test --profile bank-mail`: for device sign-in, follow the printed code
   once; the refresh token goes to the keyring.
4. `debox transfer fetch --profile bank-mail --glob '*.xlsx' --since 7d --param
   subject=report --scope mail/bank-mail`, then confirm that the messages are still unread
   in Outlook and that `fetched.jsonl` lists the files.

## On-premises Exchange (EWS)

`uv sync --extra mail`, then use a profile with `backend=ews`, `server`, `user`
(`DOMAIN\user`), `mailbox` and `auth=ntlm`, with the password bound in the keyring. Run
the same test, then fetch.
