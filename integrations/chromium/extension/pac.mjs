/** The broker matches either an exact host or exactly one wildcard label. */
export function routingScript({ listener, domains }) {
  return `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.+$/, "");
  var domains = ${JSON.stringify(domains)};
  var dot = host.indexOf(".");
  var wildcard = dot > 0 ? "*" + host.slice(dot) : null;
  if (domains.indexOf(host) >= 0 || domains.indexOf(wildcard) >= 0) {
    return ${JSON.stringify("PROXY " + listener)};
  }
  return "DIRECT";
}`;
}
