"""Capture AI Agent model-request HTTPS plaintext through a local mitmproxy.

The package is developer tooling: it starts an isolated mitmproxy instance,
records only allowlisted Agent traffic that looks like a model request, and
redacts credentials before writing the records to disk. It is not part of the
production endpoint runtime.
"""
