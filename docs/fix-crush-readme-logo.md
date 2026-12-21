# Crush in the supported harness list

Crush appeared as a text-only key between Codex and Cursor Local in the
[English](../README.md), [Chinese](../README.zh-CN.md) and
[Japanese](../README.ja.md) READMEs. The icon package pinned for the
other harnesses has no Crush entry. All three pages use the
[transparent notification icon from Crush](https://github.com/charmbracelet/crush/blob/7ff8bf3f17bade3bdb4616e0d3205beb27b8f6da/internal/ui/notification/crush-icon-solo.png)
at a fixed revision. Its pink heart works on both themes, so one image
serves both without a theme switch or a copy of the artwork in this repo.

The image uses the same 16 by 16 dimensions, middle alignment and
nonbreaking space as its neighbors. An empty alt attribute keeps the
visible name as the accessible label. If the image is unavailable, the
name, localized CLI hint and [observation guide](observe-crush.md) link
remain usable. This affects documentation only and requires no runtime,
data or downstream changes.

Compare each link and title with the previous revision. On GitHub, open
each README in light and dark mode, check alignment and wrapping at
desktop and phone widths, then follow the key to the guide. The
[pull request](https://github.com/lexmount/abyss-rs/pulls?q=is%3Apr+head%3Atask%2Ffix-crush-readme-logo)
links the rendered pages and records the results.
