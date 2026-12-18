# fastassert

The FastAssert MCP CLI on npm: the contract lockfile and CI gate for what your MCP server exposes to each agent role.

```sh
npm i -D fastassert @fastassert/mcp-test
npx fastassert version
```

Then, for the tools, prompts and resources your server lists to each role (its surface):

1. Record it: run your tests with the `@fastassert/mcp-test` helper (setup in its README), and the first run writes `fastassert.lock`. Without a JS test suite, run `npx fastassert dump --cmd "node dist/server.js"`, then `npx fastassert lock --update`.
2. Check it: `npx fastassert audit` runs the rules. Commit `fastassert.lock`.
3. In CI, a first job runs your tests (or `dump`) and uploads `.fastassert/`. A second job installs `fastassert` outside a fresh checkout, never runs npm or npx inside it, and runs `fastassert audit --ci --base <base commit>`, so it runs no code from the pull request. The workflow to copy: https://mcp.fastassert.ai/docs#ci.

The full guide is at https://mcp.fastassert.ai/docs. Source, releases and the changelog: [FastAssert/fastassert-cli](https://github.com/FastAssert/fastassert-cli).

This package has no install scripts. The binary comes from one optional dependency per platform (`@fastassert/mcp-cli-<os>-<arch>`), built and signed by the release workflow of [FastAssert/fastassert-cli](https://github.com/FastAssert/fastassert-cli). The `fastassert` command is a small Node launcher that runs it and passes its exit code through.

macOS and Linux, x64 and arm64. On Windows, run it under WSL or in CI; native Windows is planned for v0.1.x. If you install with `--omit=optional`, the binary is left out and the launcher says so.
