# fastassert

The FastAssert MCP CLI on npm: the contract lockfile and CI gate for what your MCP server exposes to each agent role.

```sh
npm i -D fastassert @fastassert/mcp-test
npx fastassert version
```

This package has no install scripts. The binary comes from one optional dependency per platform (`@fastassert/mcp-cli-<os>-<arch>`), built and signed by the release workflow of [FastAssert/fastassert-cli](https://github.com/FastAssert/fastassert-cli). The `fastassert` command is a small Node launcher that runs it and passes its exit code through.

macOS and Linux, amd64 and arm64. On Windows, run it under WSL or in CI; native Windows is planned for v0.1.x. If you install with `--omit=optional`, the binary is left out and the launcher says so.
