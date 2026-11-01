# Source-review 改修の検証結果（2026-11-01）

ベースコミット: `0cee311`。以下は本改修のコミット前（2026-11-01）の検証記録。
コード・テスト・config・rules・sample・CI定義をパス順に連結したSHA-256:
`c2f9a48200da449a6ae6d4065b2f1cb8353e15ae3a28fad0b891dafe5bb897f7`。文書と生成されたwork/reportsはこのhashに含めない。

## 実装した範囲

- 5件の基盤修正（Git filter実行、SARIF構造、証拠上書き、fingerprint対象漏れ、verified条件）。
- schema v2のファイルmanifest、旧run読み取り専用、writer lock。
- digest固定のSemgrep CE / zizmor / Gitleaks / Trivyをoffline Dockerで実行。
- 明示setup、DB hash検証、失敗/対象外/未選択/部分解析を表示するsummary。
- bounded source/search、観測ソースのEvidence登録、tool/kind/severityフィルタ。
- 脆弱版・修正版・safe control、外部期待値manifest、Quick StartとCI定義。

## 実行した検証

| 検証 | 結果 |
| --- | --- |
| `make check` | PASS: supply-chain、format、Ruff、mypy、115 tests |
| 通常checkの実スキャナ2件 | 明示SKIP（自動downloadしないため） |
| `pytest tests/test_real_scanners.py --real-scanners -q` | PASS: 2 tests、57.12秒 |
| 実スキャン後のCLI walkthrough | PASS: source/search/Evidence/Invariant/Hypothesis |
| `git diff --check` | PASS |
| GitHub hosted workflow実行 | NOT RUN: workflow未push。定義は実zizmorで検査 |
| Python 3.12 runnerでの実行 | NOT RUN: ローカルはPython 3.13.5。CIは3.12指定 |

Docker Engine 26.1.4、Linux x86_64で検証。ツールversion/imageは
`config/scanners.json`、DBは2026-11-01取得snapshot。
DB本体SHA-256: `a7823747dd06ba41a12535bc5db22772b2950764d9415db763ac1da1ebcb260e`。

実ツールの正規化Evidence件数（件数自体は合否基準ではない）:

| Tool | vulnerable | fixed |
| --- | ---: | ---: |
| semgrep | 2 | 0 |
| zizmor | 7 | 2 |
| gitleaks | 1 | 0 |
| trivy | 26 | 9 |

合否は `examples/billing/expectations.json` のrule/path/line、修正版での対応検出消失、
`controls/safe.ts` の陰性対照、成果物への疑似秘密値非保存で判定した。
修正版に残るzizmor/Trivyの指摘はseed対象外の設定強化項目。欠陥不在の証明とはしない。
JS/Pythonの選択したtaintルールも実Semgrepで検証し、ハーネスCI定義は実zizmorで指摘0件。

実行run:
- vulnerable: `RUN-20261101T115031Z-22e11f0f0f0d`
- fixed: `RUN-20261101T115058Z-c7f9c98e5de0`
- 手動仮説: `HYP-715c822756f27efe9075`（状態 `hypothesis`）

詳細な実行記録はローカルの `reports/source-review-integration.json`、
`reports/source-review-walkthrough.json` と各 `work/<run-id>/` にある。
これらはgitignore対象。実テスト用ターゲットはpytest一時領域のため、将来のpytestが
消去し得る。再実行はsampleを新規prepareする。元の記録を自動書換えしない。

## 残している境界

ModelForge連携、LLM orchestration、アプリ起動、PoC、独立Verifier、Finding永続化と
最終レポートは今回実装していない。`verified`モデルの整合性条件は独立検証の代替ではない。
通常のsource-reviewで使うのは隔離された4ツールで、ホストSemgrepへの自動fallbackはない。
依存DBのonline refreshやスキャナversion更新は別途期待値を確認する。
