## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation / packaging / CI
- [ ] Refactor / chore

## Verification Checklist

- [ ] `pnpm version:check`
- [ ] `pnpm typecheck && pnpm test && pnpm build`
- [ ] `pnpm engine:test`
- [ ] `cargo test --manifest-path src-tauri/Cargo.toml`
- [ ] `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`
- [ ] Updated both `src/i18n/en.ts` and `src/i18n/zh-CN.ts` (if UI text changed)
