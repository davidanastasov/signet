# Cleanup: blank lines around blocks and returns, gofumpt

`.golangci.yml` now enables golangci-lint's `wsl_v5` linter with a single check, `after-block`: a statement that
directly follows a block's closing `}` (`if`, `for`, `switch`, `select`, function literal) needs a blank line above
it. The linter's other checks stay off (`default: none`).

It also enables:

- `nlreturn` (`block-size: 2`): a blank line before `return`, `break` and `continue`, except in blocks of at most two
  statements, such as `if err != nil { return err }`.
- `nolintlint`: every `//nolint` names its linter and is still needed.
- `gofumpt` in place of `gofmt`: a stricter gofmt (no blank lines at the start or end of a block, `0o` octals, and
  so on).

```go
if err != nil {
	t.Fatal(err)
}

for _, want := range wants {
```

Until the existing code is fixed, `make lint` fails. On 2026-12-21 `authenticator` alone had 592 `after-block`
places, 235 `nlreturn` and 2 `nolintlint`.

## Steps

1. Commit or set aside other work first. The fix touches almost every Go file, and uncommitted changes in the same
   files will conflict.
2. Let the linter fix them, then format:

   ```sh
   for m in dbusapi authenticator client; do
     (cd $m && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run --fix ./... && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 fmt ./...)
   done
   ```

3. Check what changed besides added blank lines. This lists only the other changes, which should be gofumpt's
   and `nolintlint` fixes; read them:

   ```sh
   git diff -U0 -- '*.go' | grep '^[+-]' | grep -vE '^(\+\+\+|---|\+$)'
   ```

4. `make lint` and `make test` pass.
5. Commit the fix on its own, delete this file in the same commit, and merge it before branches that touch the same
   files. Those branches then rebase onto it: their conflicts are only blank lines.
