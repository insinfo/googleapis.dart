## 1.0.0

- First release.
- `WorkspaceDirectoryClient`: Admin SDK Directory API client acting as a
  Workspace admin through a service account with domain-wide delegation
  (`getUser`, `setPasswordHash`, `setRandomPassword`, `signOut`, `listUsers`),
  with automatic token renewal and typed `WorkspaceAdminException` errors that
  never carry tokens, assertions, keys or password hashes.
- `Sha512Crypt`: SHA-512 crypt (`$6$`, optional `rounds=`) over UTF-8 bytes,
  checked against the glibc test vectors and `openssl passwd -6`.
- `package:google_workspace_admin_kit/testing.dart`: `FakeGoogleWorkspace`
  (local token endpoint and Directory API users) and `TestServiceAccount`
  (RSA key generated on the fly).
