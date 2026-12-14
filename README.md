# attest-chain
[![ci](https://github.com/xuange-hu/attest-chain/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/attest-chain/actions/workflows/ci.yml)

**「这个二进制，真的由这份源码、这个 builder 构建出来吗？」——离线、零依赖，逐项给出可复核判定。**

## 安装

```bash
pip install "git+https://github.com/xuange-hu/attest-chain.git"
attest-chain --help  # 装完直接可用；不想装就用 python -m attest_chain
```

## 3 步跑通

```bash
python -c "import hashlib;open('/tmp/a.bin','wb').write(b'app');open('/tmp/s.json','w').write('{\"subject\":[{\"name\":\"app.bin\",\"digest\":{\"sha256\":\"'+hashlib.sha256(b'app').hexdigest()+'\"}}],\"predicate\":{\"buildDefinition\":{\"buildType\":\"github-hosted\",\"externalParameters\":{\"source\":\"https://github.com/acme/app\"}},\"materials\":[{\"uri\":\"git+https://github.com/acme/app\"}]}}')"
python -m attest_chain --statement /tmp/s.json --artifact /tmp/a.bin
python -m attest_chain --statement /tmp/s.json --artifact /tmp/a.bin --format json --source acme/app --fail-on inconsistent
```

真实输出（节选）：

```
attest-chain: app.bin -> CONSISTENT
  [ok] subject_digest_match: sha256 declared=a172cedcae47474b615c54d510a5d84a8dea3032e958587430b413538be3f333 actual=a172cedcae47474b615c54d510a5d84a8dea3032e958587430b413538be3f333
  [ok] builder_identified: builder/buildType=github-hosted
  [ok] source_matches: expected='acme/app' statement='https://github.com/acme/app'
  [ok] materials_recorded: 1 material(s); buildType=github-hosted
note: scope: verifies statement-to-artifact consistency, NOT the cryptographic signature chain. Use sigstore/cosign for signature verification.
```

## 为什么不一样

- **诚实的范围声明**：只验证「声明与产物一致」，不冒充签名验证。范围说明是 note 不是伪失败的 check——避免"永远红"的假门禁。
- **每一项都可复核**：`declared=` 与 `actual=` 并列输出，读者能自己算 SHA-256。
- **双向过滤**：`--source` / `--builder` 可断言来源与构建器，篡改 statement 立即报出字段级证据。
- **两种格式同结论**：text / JSON 共用 `Verdict`，`CONSISTENT` 与 `consistent` 恒一致；`--fail-on inconsistent` 可当 CI 门禁。

## 验证

```bash
PYTHONPATH=src python -m pytest -q
```

## 扩展方向

- 接入 sigstore/cosign 做真实签名链验证（本工具作为前置一致性层）
- 支持 DSSE envelope 解析与 in-toto v0.1 旧格式
- 与 secgraph 打通：把每条 check 作为 evidence 节点

## 同一支舰队

这九个工具共用一套写法：零依赖、确定性、每条结论都带能自己复核的位置（偏移 / 行号 / 指针）。
它们各管一件事，也可以串起来用——报告都是 JSON，喂给下一步不需要适配层。

- [entropy-lens](https://github.com/xuange-hu/entropy-lens) — 字节级香农熵 + HTML 热力图
- [jwt-forensics](https://github.com/xuange-hu/jwt-forensics) — JWT 结构取证
- [constant-time-audit](https://github.com/xuange-hu/constant-time-audit) — 时序侧信道候选点
- [canary-config-diff](https://github.com/xuange-hu/canary-config-diff) — 配置漂移只报改变行为的差异
- [blast-radius](https://github.com/xuange-hu/blast-radius) — 凭据泄露的可达范围
- [attest-chain](https://github.com/xuange-hu/attest-chain) — 声明与产物一致性（就是本仓库）
- [policy-ce-engine](https://github.com/xuange-hu/policy-ce-engine) — agent 工具调用的序列策略
- [prompt-inject-lint](https://github.com/xuange-hu/prompt-inject-lint) — prompt 注入模式静态检查
- [sbom-poison-diff](https://github.com/xuange-hu/sbom-poison-diff) — SBOM 投毒信号对比

要一次性把仓库里所有配置类问题扫成一份 SARIF（含跨引擎互证），用 [seclint](https://github.com/xuange-hu/seclint)。
