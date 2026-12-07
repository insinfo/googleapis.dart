// Copyright 2026. Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file at the root of this repository.

/// Rewrites Dart 3.8 "null-aware elements" into the equivalent Dart 3.0+
/// collection `if` elements, so the code compiles with a Dart 3.6 SDK.
///
/// Transformations (`K` is the map key, `E` the element expression):
///
/// * `K: ?x`                          -> `if (x != null) K: x`
/// * `K: ?x == null ? null : V`       -> `if (x != null) K: V`
/// * `K: ?E` (any other expression)   -> `if (E case final v?) K: v`
/// * `?x` / `?E` in lists and sets     -> same rules without the key.
///
/// All three forms keep the original semantics: the entry is added only when
/// the value is non-null, and `E` is evaluated exactly once in the generic
/// form (the first two forms only re-read a local variable/parameter).
///
/// Usage:
///   dart run tool/dart36/downgrade_null_aware_elements.dart <dir-or-file>...
///   dart run tool/dart36/downgrade_null_aware_elements.dart --check <dir>...
///
/// With `--check`, nothing is written and the exit code is 1 if any
/// null-aware element is still present.
library;

import 'dart:io';

void main(List<String> args) {
  final check = args.contains('--check');
  final paths = args.where((a) => a != '--check').toList();
  if (paths.isEmpty) {
    stderr.writeln('usage: downgrade_null_aware_elements.dart [--check] '
        '<dir-or-file>...');
    exit(64);
  }
  var files = 0;
  var changedFiles = 0;
  var elements = 0;
  final stats = <String, int>{};
  for (final p in paths) {
    final entities = FileSystemEntity.isDirectorySync(p)
        ? Directory(p)
            .listSync(recursive: true)
            .whereType<File>()
            .where((f) => f.path.endsWith('.dart'))
        : [File(p)];
    for (final f in entities) {
      files++;
      final src = f.readAsStringSync();
      final result = rewrite(src, f.path, stats);
      if (result.count > 0) {
        changedFiles++;
        elements += result.count;
        if (!check) f.writeAsStringSync(result.text);
      }
    }
  }
  stdout.writeln('scanned $files files; null-aware elements: $elements '
      'in $changedFiles files; ${check ? 'check only' : 'rewritten'}');
  stats.forEach((k, v) => stdout.writeln('  $k: $v'));
  if (check && elements > 0) exit(1);
}

class RewriteResult {
  final String text;
  final int count;
  RewriteResult(this.text, this.count);
}

enum _T { ident, string, number, punct }

class _Tok {
  final _T type;
  final int start;
  final int end;
  final String text;
  _Tok(this.type, this.start, this.end, this.text);
  @override
  String toString() => '$type($text)@$start';
}

final _identRe = RegExp(r'^[A-Za-z_$][A-Za-z0-9_$]*$');
final _nullCheckRe = RegExp(
  r'^([A-Za-z_$][A-Za-z0-9_$]*)\s*==\s*null\s*\?\s*null\s*:\s*([\s\S]+)$',
);

RewriteResult rewrite(String src, String path, Map<String, int> stats) {
  final toks = _Lexer(src, path).tokenize();
  final edits = <(int, int, String)>[];
  for (var i = 0; i < toks.length; i++) {
    final t = toks[i];
    if (t.type != _T.punct || t.text != '?') continue;
    if (i == 0) continue;
    final prev = toks[i - 1];
    if (prev.type != _T.punct || !const {':', '{', '[', ','}.contains(prev.text)) {
      continue; // conditional operator or nullable type
    }
    // Find the end of the element expression.
    var depth = 0;
    var j = i + 1;
    for (; j < toks.length; j++) {
      final x = toks[j];
      if (x.type != _T.punct) continue;
      if (const {'(', '[', '{'}.contains(x.text)) depth++;
      if (const {')', ']', '}'}.contains(x.text)) {
        if (depth == 0) break;
        depth--;
      }
      if (x.text == ',' && depth == 0) break;
    }
    if (j >= toks.length) throw StateError('$path: unterminated element at $t');
    final exprStart = toks[i + 1].start;
    final exprEnd = toks[j - 1].end;
    final expr = src.substring(exprStart, exprEnd);

    String? key;
    int elemStart;
    if (prev.text == ':') {
      // Map entry: the key spans back to the previous `,` or `{` at depth 0.
      var k = i - 2;
      var d = 0;
      for (; k >= 0; k--) {
        final x = toks[k];
        if (x.type != _T.punct) continue;
        if (const {')', ']', '}'}.contains(x.text)) d++;
        if (const {'(', '[', '{'}.contains(x.text)) {
          if (d == 0) break;
          d--;
        }
        if (x.text == ',' && d == 0) break;
      }
      final keyToks = toks.sublist(k + 1, i - 1);
      if (keyToks.isEmpty) throw StateError('$path: empty key at $t');
      final first = keyToks.first.text;
      if (first == 'if' || first == 'for' || first == '...' || first == '...?') {
        throw StateError('$path: unsupported element prefix at $t');
      }
      elemStart = keyToks.first.start;
      key = src.substring(elemStart, keyToks.last.end);
    } else {
      elemStart = t.start;
    }

    String condition;
    String value;
    String kind;
    final nullCheck = _nullCheckRe.firstMatch(expr);
    if (_identRe.hasMatch(expr)) {
      condition = '$expr != null';
      value = expr;
      kind = 'identifier';
    } else if (nullCheck != null) {
      condition = '${nullCheck[1]} != null';
      value = nullCheck[2]!.trim();
      kind = 'x == null ? null : value';
    } else {
      condition = '$expr case final v?';
      value = 'v';
      kind = 'other expression (if-case)';
    }
    stats[kind] = (stats[kind] ?? 0) + 1;
    final replacement =
        key == null ? 'if ($condition) $value' : 'if ($condition) $key: $value';
    edits.add((elemStart, exprEnd, replacement));
  }
  if (edits.isEmpty) return RewriteResult(src, 0);
  final sb = StringBuffer();
  var pos = 0;
  for (final (s, e, r) in edits) {
    if (s < pos) throw StateError('$path: overlapping edits at $s');
    sb
      ..write(src.substring(pos, s))
      ..write(r);
    pos = e;
  }
  sb.write(src.substring(pos));
  return RewriteResult(sb.toString(), edits.length);
}

/// Minimal Dart lexer: skips whitespace and comments, treats string literals
/// (including interpolations, raw and triple-quoted strings) as single tokens.
class _Lexer {
  final String s;
  final String path;
  int i = 0;
  final out = <_Tok>[];
  _Lexer(this.s, this.path);

  static const _punct3 = ['...', '?..', '>>>', '...?', '??='];
  static const _punct2 = [
    '?.', '??', '?[', '==', '!=', '=>', '<=', '>=', '&&', '||', '++', '--',
    '+=', '-=', '*=', '/=', '..', '<<', '>>', '~/',
  ];

  List<_Tok> tokenize() {
    while (i < s.length) {
      _lexOne();
    }
    return out;
  }

  bool _isIdStart(int c) =>
      (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95 || c == 36;
  bool _isIdPart(int c) => _isIdStart(c) || (c >= 48 && c <= 57);

  void _lexOne() {
    final c = s.codeUnitAt(i);
    if (c == 32 || c == 9 || c == 10 || c == 13) {
      i++;
      return;
    }
    if (s.startsWith('//', i)) {
      final nl = s.indexOf('\n', i);
      i = nl < 0 ? s.length : nl + 1;
      return;
    }
    if (s.startsWith('/*', i)) {
      var depth = 0;
      while (i < s.length) {
        if (s.startsWith('/*', i)) {
          depth++;
          i += 2;
        } else if (s.startsWith('*/', i)) {
          depth--;
          i += 2;
          if (depth == 0) break;
        } else {
          i++;
        }
      }
      return;
    }
    final start = i;
    if (c == 0x27 || c == 0x22 || (c == 0x72 && i + 1 < s.length &&
        (s.codeUnitAt(i + 1) == 0x27 || s.codeUnitAt(i + 1) == 0x22))) {
      _skipString();
      out.add(_Tok(_T.string, start, i, s.substring(start, i)));
      return;
    }
    if (_isIdStart(c)) {
      while (i < s.length && _isIdPart(s.codeUnitAt(i))) {
        i++;
      }
      out.add(_Tok(_T.ident, start, i, s.substring(start, i)));
      return;
    }
    if (c >= 48 && c <= 57) {
      while (i < s.length &&
          RegExp(r'[0-9A-Za-z_.]').hasMatch(s[i]) &&
          !(s[i] == '.' && i + 1 < s.length && s[i + 1] == '.')) {
        i++;
      }
      out.add(_Tok(_T.number, start, i, s.substring(start, i)));
      return;
    }
    for (final p in _punct3) {
      if (s.startsWith(p, i)) {
        i += p.length;
        out.add(_Tok(_T.punct, start, i, p));
        return;
      }
    }
    for (final p in _punct2) {
      if (s.startsWith(p, i)) {
        i += p.length;
        out.add(_Tok(_T.punct, start, i, p));
        return;
      }
    }
    i++;
    out.add(_Tok(_T.punct, start, i, s[start]));
  }

  void _skipString() {
    var raw = false;
    if (s[i] == 'r') {
      raw = true;
      i++;
    }
    final q = s[i];
    final triple = s.startsWith('$q$q$q', i);
    final delim = triple ? '$q$q$q' : q;
    i += delim.length;
    while (i < s.length) {
      if (s.startsWith(delim, i)) {
        i += delim.length;
        return;
      }
      final ch = s[i];
      if (!raw && ch == r'\') {
        i += 2;
        continue;
      }
      if (!raw && s.startsWith(r'${', i)) {
        i += 2;
        var depth = 0;
        while (i < s.length) {
          final cc = s.codeUnitAt(i);
          if (cc == 0x27 || cc == 0x22 || (cc == 0x72 && i + 1 < s.length &&
              (s.codeUnitAt(i + 1) == 0x27 || s.codeUnitAt(i + 1) == 0x22))) {
            _skipString();
            continue;
          }
          if (s[i] == '{') depth++;
          if (s[i] == '}') {
            if (depth == 0) {
              i++;
              break;
            }
            depth--;
          }
          i++;
        }
        continue;
      }
      if (!triple && (ch == '\n')) {
        throw StateError('$path: newline in single-line string at $i');
      }
      i++;
    }
    throw StateError('$path: unterminated string');
  }
}
