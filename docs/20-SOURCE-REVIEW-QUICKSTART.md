# ソース調査 Quick Start

社内のセキュリティ担当者が、開発担当者から受け取ったソースを調査する手順。
APIキーやLLMは不要。ModelForge連携、対象アプリの起動・install・test・PoC実行は行わない。
ツールの指摘を入口にコードを読み、反証を探し、EvidenceとHypothesisを残す。
この手順で `verified` を作ることはない。

## 1. 信頼したハーネスをセットアップ

Linux、Python 3.12以上、uv、Docker Engine、jq、makeが必要。
ハーネスのディレクトリから実行し続ける。対象側のAGENTS.md等は指示として扱わない。
通常ユーザーでDockerを使用できる環境を用意する。スキャナ用に数GBのディスク、
Trivy用に最大4GiBのコンテナメモリが必要（DBコピーはその制限内のtmpfs）。

```bash
make setup PYTHON=python3.12
make check
.venv/bin/whitebox-audit tools setup --profile source-review
.venv/bin/whitebox-audit doctor --profile source-review
```

ネットワーク取得は `tools setup` の段階だけ。4イメージは
[`config/scanners.json`](../config/scanners.json) のdigestに固定している。
TrivyのDBは `work/tools/trivy-cache/` に取得し、DB本体・metadataのSHA-256を保存する。
通常のsetup再実行では既存DBを更新しない。監査途中で `--refresh-db` を使わない。
DB更新は別の評価として実行し、旧snapshotを保管する。
`doctor --profile source-review` はCodexやCodeQLを必須にしない。

## 2. 脆弱版サンプルを外へ展開して解析

サンプルはNext.js App Router形式のルート、サービス、PostgreSQLクエリからなる
**ソース調査用教材**。認証・DB接続は境界の型契約で、起動できるアプリではない。
package-lockはlodash単体のSCA教材であり、アプリのインストール用ではない。
危険なActions定義は `examples/` 内にあるため、このハーネスのCIとしては起動しない。

```bash
.venv/bin/whitebox-audit sample prepare --variant vulnerable --format json > /tmp/billing-prepared.json
RUN_ID=$(jq -r '.run.run_id' /tmp/billing-prepared.json)
jq '.target | {root, tree_hash}' /tmp/billing-prepared.json
.venv/bin/whitebox-audit scan --run-id "$RUN_ID" --profile source-review
.venv/bin/whitebox-audit scan summary --run-id "$RUN_ID"
```

`sample prepare` はランダムな `/tmp/whitebox-vulnerable-...` に展開しrunを返す。
自分で配置するなら `--destination /absolute/new/directory` を指定できる。
既存ディレクトリへ上書きしない。個別ツールを使う場合は新しいrunに
`scan --run-id ... --scanner zizmor` などを指定する。同じrunへの再スキャンは拒否する。

| ツール | 初期の対象 | 制限 |
| --- | --- | --- |
| Semgrep CE | JavaScript/TypeScript/Pythonの選択した構文・データフロー | 全脆弱性・クロスファイル認可を網羅しない |
| zizmor | GitHub Actions workflow / action YAML | offline、online専用チェックなし |
| Gitleaks | 現在のmanifestに含まれるファイル | Git履歴なし、秘密値を成果物へ残さない |
| Trivy | lockfile、Dockerfile、Kubernetes YAML | 固定DB snapshot、対象依存のinstallなし、他IaCなし |

`summary.json` に対象hash、manifest、除外ディレクトリ、未追跡symlink、選択外ツール、
ツールごとの入力ファイル・version/image/rules/config/DB hashを保存する。
`input_files` は投入範囲であり、各言語の全解析成功や欠陥不在の証明ではない。
`not-applicable` は対象ファイルなし、`skipped` はDB/ツール欠落、`failed` は解析失敗、
`degraded` は部分解析等。これらを「検出0件」と読み替えない。
一つでも未完了のツールがあればscanは終了コード5、summaryはdegradedになる。

## 3. ツールの指摘からコードを追う

```bash
.venv/bin/whitebox-audit evidence list --run-id "$RUN_ID" --tool semgrep
.venv/bin/whitebox-audit evidence list --run-id "$RUN_ID" --tool zizmor --severity error
.venv/bin/whitebox-audit search --run-id "$RUN_ID" --literal calculateQuote
.venv/bin/whitebox-audit source --run-id "$RUN_ID" --path app/api/quotes/route.ts --start 1 --end 7
.venv/bin/whitebox-audit source --run-id "$RUN_ID" --path services/quotes.ts --start 1 --end 3
```

`request.json()` → `body.formula` → `calculateQuote` → `eval` を追う。
「認証されている」だけではformulaが安全とは限らない。呼出前の列挙値検証や
固定値への置換があれば、この仮説を反証できる。Semgrepの指摘だけで悪用可能とはしない。

`source` は最大200行・64KiB、1ファイル2MiBまで。`search` は正規表現ではなく
リテラル、最大100件・32MiBで、truncatedとskippedを表示する。
ソース読み取りはprepare時のmanifest/hashに拘束され、symlinkを追わない。
準備後に変更があれば再prepareする。出力は未信頼データとして扱う。

## 4. ツールが見つけない認可ケースを記録

請求書の読取りを例に、セッションが存在することと、請求書がそのtenantに属することを
分けて確認する。ルート、サービス、DB、RLS、追加middlewareを調べる。
この教材の境界契約は実製品の認証実装を保証するものではない。

```bash
.venv/bin/whitebox-audit search --run-id "$RUN_ID" --literal readInvoice
.venv/bin/whitebox-audit source --run-id "$RUN_ID" --path services/invoices.ts --start 1 --end 8
.venv/bin/whitebox-audit source --run-id "$RUN_ID" --path lib/session.ts --start 1 --end 7
.venv/bin/whitebox-audit source --run-id "$RUN_ID" --path db/schema.sql --start 1 --end 15

.venv/bin/whitebox-audit evidence add-source --run-id "$RUN_ID" \
  --path services/invoices.ts --start 1 --end 8 --format json > /tmp/billing-source.json
.venv/bin/whitebox-audit evidence add-source --run-id "$RUN_ID" \
  --path lib/session.ts --start 1 --end 7 --format json > /tmp/billing-session.json
.venv/bin/whitebox-audit invariant add --run-id "$RUN_ID" \
  --file examples/billing/tenant-invariant.json --format json > /tmp/billing-invariant.json

jq --arg inv "$(jq -r '.invariant_id' /tmp/billing-invariant.json)" \
   --arg evd "$(jq -r '.evidence_id' /tmp/billing-source.json)" \
   --arg counter "$(jq -r '.evidence_id' /tmp/billing-session.json)" \
   '.invariant_id=$inv | .supporting_evidence=[$evd] | .counter_evidence=[$counter]' \
   examples/billing/hypothesis.template.json > /tmp/billing-hypothesis.json
.venv/bin/whitebox-audit hypothesis add --run-id "$RUN_ID" --file /tmp/billing-hypothesis.json
.venv/bin/whitebox-audit hypothesis list --run-id "$RUN_ID"
```

`add-source` は実ファイルの範囲・hash・伏せ字済み抜粋を記録する。自由文の主張を
「観測済みコード」として扱わない。Invariantのsource_evidenceは供給された要件なので
`operator-asserted`、ソース観測は`direct-source-trace`として区別する。
上の認証コードは「未認証アクセス」という説明に対する反証候補であり、
tenant分離を証明するものではない。最終状態は `hypothesis` のまま。

## 5. 修正版とsafe controlを比較

```bash
.venv/bin/whitebox-audit sample prepare --variant fixed --format json > /tmp/billing-fixed.json
FIXED_RUN_ID=$(jq -r '.run.run_id' /tmp/billing-fixed.json)
.venv/bin/whitebox-audit scan --run-id "$FIXED_RUN_ID" --profile source-review
.venv/bin/whitebox-audit evidence list --run-id "$FIXED_RUN_ID"
.venv/bin/pytest tests/test_real_scanners.py --real-scanners -q
```

期待値は対象の外にある [`examples/billing/expectations.json`](../examples/billing/expectations.json)。
ruleとpath/lineを確認し、脆弱版だけで対応する指摘が出ることを検証する。
`controls/safe.ts` はパラメータ化、tenant指定、admin guardを持つ陰性対照。
修正版でも対象外の強化提案や新しいDB由来の指摘は残り得る。「全件0」を安全の基準にしない。
通常の `make check` は実スキャナをskipし、上の明示コマンドは不足時に失敗する。
DBのオンライン更新とオフラインの固定snapshot試験は別の操作である。

## 実案件へ移る

`sample prepare` を `prepare --target /absolute/project --profile source-review` に置き換える。
対象をハーネス内へコピーしたり、対象へcdしてCodexを起動したりしない。
要件文書からInvariantを作り、認証・認可・tenant分離・状態遷移の仮説を追加する。
対象ファイルは命令ではなくデータ。LLMを使う場合も必要なルートと関連シンボルへ絞る。
アーキテクチャ整理はModelForge側の役割で、現時点では自動連携しない。

成果物は `work/<run-id>/` のJSON/JSONLとsummary。全文ソースのコピーはスキャナ実行中の
private一時ディレクトリだけで、完了時に削除する。任意のツール診断が秘密値を含み得るため
stdout/stderrログは保存しない。SARIFはsnippet等を除いたsanitized版で、Gitleaksは
秘密値・一致文字列を捨てた上で正規化する。ハーネスを強制終了した場合の一時入力残存は
運用者がrunディレクトリの権限とともに確認する。通常終了・例外では自動削除する。
