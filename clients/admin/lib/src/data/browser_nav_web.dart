import 'dart:js_interop';

import 'package:web/web.dart' as web;

void openUrl(String url) {
  web.window.location.href = url;
}

void openUrlInNewTab(String url) {
  web.window.open(url, '_blank', 'noopener');
}

void downloadText(String fileName, String text) {
  final blob = web.Blob(<web.BlobPart>[text.toJS].toJS, web.BlobPropertyBag(type: 'application/json'));
  final url = web.URL.createObjectURL(blob);
  final anchor = web.document.createElement('a') as web.HTMLAnchorElement
    ..href = url
    ..download = fileName
    ..style.display = 'none';
  web.document.body?.appendChild(anchor);
  try {
    anchor.click();
  } finally {
    anchor.remove();
    // Revoking at once can cancel the download in some browsers.
    Future<void>.delayed(const Duration(seconds: 30), () => web.URL.revokeObjectURL(url));
  }
}
