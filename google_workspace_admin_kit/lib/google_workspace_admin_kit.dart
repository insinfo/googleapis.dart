// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// Google Workspace Admin SDK helpers for password synchronization: a
/// Directory API client acting through a service account with domain-wide
/// delegation, and SHA-512 crypt (`$6$`) over UTF-8 bytes.
///
/// Only types of this kit are exported; the generated Directory API library
/// is used internally and no other Google API library is loaded.
library;

export 'src/directory_client.dart' show WorkspaceDirectoryClient;
export 'src/model.dart'
    show
        DirectoryScopes,
        WorkspaceAdminException,
        WorkspaceAdminFailure,
        WorkspaceUser;
export 'src/sha512_crypt.dart' show Sha512Crypt;
