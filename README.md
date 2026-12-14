# attest-chain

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
