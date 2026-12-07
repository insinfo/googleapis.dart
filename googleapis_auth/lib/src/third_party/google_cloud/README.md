# Vendored copy of `package:google_cloud` 0.5.0

The files `constants.dart`, `gcp_project.dart` and `metadata.dart` in this
directory are unmodified copies of `lib/src/` from
[`package:google_cloud` 0.5.0](https://pub.dev/packages/google_cloud/versions/0.5.0)
(<https://github.com/googleapis/google-cloud-dart/tree/main/pkgs/google_cloud>),
Copyright 2022 Google LLC, licensed under the Apache License, Version 2.0
(see [LICENSE](LICENSE) in this directory).

They are vendored in `googleapis_auth_compat` only because every release of
`google_cloud` accepted by `googleapis_auth` 2.4.0 (`>=0.3.0 <0.6.0`) requires
Dart 3.9, while this fork targets Dart 3.6. The code itself does not use any
language feature newer than Dart 3.0.
