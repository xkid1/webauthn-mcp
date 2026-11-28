# Accessibility

We want people to be able to use, understand, and contribute to `webauthn-mcp` regardless of
their access needs. This project is an MCP server and Rust library; it does not provide its own
visual interface. The MCP client and the application that presents WebAuthn prompts control much
of the user-facing experience.

## What we do

- Write documentation with descriptive headings, meaningful link text, and text alternatives for
  informative images.
- Keep instructions and tool descriptions clear, and do not rely on color or visual appearance
  alone to convey meaning.
- Preserve useful structured and text output so MCP clients can present results through their
  supported assistive technologies.
- Consider accessibility when reviewing documentation, tool descriptions, and examples.

We do not claim formal conformance with a particular accessibility standard. The accessibility
of a complete passkey flow also depends on the user's browser, operating system, authenticator,
MCP client, and application.

## Report an accessibility issue

Open an [issue](https://github.com/xkid1/webauthn-mcp/issues/new/choose) with the relevant page,
tool, or workflow; what you expected; and what happened. Include your operating system, MCP
client, and assistive technology only if you are comfortable sharing them. Do not include
passwords, private keys, credentials, enrollment grants, or real user data.

If the issue could expose a security vulnerability, do not report it publicly. Follow the private
reporting instructions in [SECURITY.md](SECURITY.md).

## Contribute

Accessibility improvements to documentation, tool names and descriptions, and examples are
welcome. See [Contributing.md](Contributing.md) for the contribution process.
