# Browser observation settings

The protected local path `/v1/browser/observation` exposes the built-in
ChatGPT Web switch and its conversation text preference. GET reports the
committed values, global capture availability and whether ordinary explicit
traffic to chatgpt.com is eligible for HTTPS inspection. PATCH accepts a
single `setting` (chatgpt or text) and a boolean `enabled`. Each write takes
the broker's runtime policy lock. Custom user-defined matchers are read-only.

The native companion authenticates with the lowercase hexadecimal
HMAC-SHA256 of the UTF-8 string `abyss.browser-observation.v1`, keyed with
the ASCII broker token for the current process. This derived bearer works on
the dedicated endpoint only. Neither bearer belongs in the browser. Changing
a Web setting never grants TLS observation, alters the desktop Harness, enables
the global hook or changes uploads, images or tool calls.
