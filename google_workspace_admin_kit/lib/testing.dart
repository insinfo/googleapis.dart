// Copyright 2026, the google_workspace_admin_kit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// Test support: a local fake Google (OAuth token endpoint and Directory API
/// users) and a service account key generated on the fly. Uses `dart:io`;
/// meant for tests only.
library;

export 'src/testing/fake_google_workspace.dart'
    show
        FakeCall,
        FakeGoogleError,
        FakeGoogleWorkspace,
        FakeOperation,
        FakeTokenAssertion,
        FakeWorkspaceUser,
        TestServiceAccount;
export 'src/testing/rsa.dart' show TestRsaKeyPair;
