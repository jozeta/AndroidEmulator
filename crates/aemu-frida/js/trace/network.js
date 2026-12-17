// Network preset: where the app connects (scheme, host, port and path).
// Never path parameters, the query, fragment, headers or bodies.

import Java from 'frida-java-bridge';
import { cls, hookWhenLoaded, num, pathOnly, text, traced } from './common.js';

const P = 'network';

// A java.net.URL as scheme://host[:port]/path, without path parameters.
function urlText (u) {
  const port = u.getPort();
  return text(u.getProtocol() + '://' + u.getHost() + (port === -1 ? '' : ':' + port) + pathOnly(u.getPath()));
}

// An InetSocketAddress as host:port; another address as its class name.
function addressText (v) {
  try {
    return text(v.getHostString() + ':' + v.getPort());
  } catch (e) {
    return cls(v);
  }
}

// An okhttp3 Request as its method and scheme://host:port/path, without
// path parameters.
function requestText (r) {
  const u = r.url();
  return [text(r.method()), text(u.scheme() + '://' + u.host() + ':' + u.port() + pathOnly(u.encodedPath()))];
}

export default function install () {
  Java.perform(() => {
    hookWhenLoaded([
      traced(P, 'java.net.URL', 'openConnection', (a, self) => [urlText(self), cls(a[0])]),
      traced(P, 'java.net.Socket', 'connect', (a) => [addressText(a[0]), num(a[1])]),
      traced(P, 'okhttp3.OkHttpClient', 'newCall', (a) => requestText(a[0]))
    ]);
  });
}
