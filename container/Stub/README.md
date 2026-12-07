# MPAS スタブ（テスト用の IdP コンテナ）

**Open棟梁 や、その他のクライアントのテストから、MPAS を IdP のスタブとして起動する**ためのもの（#294）。
OAuth2 / OIDC / SAML2 の IdP として動く（**中身は net10.0 版の MPAS そのもの**で、応答を偽装するスタブではない）。

**E2E 用の `..\E2E\` とは別のもの**である。プロジェクト名（`mpas-stub`）・ポート（既定 44310）・鍵の置き場を分けてあり、
**同じホストで E2E のコンテナと同時に動かせる。**

## 1. 使い方

**前提** : Docker（compose v2）、.NET 10 SDK、`root\Readme.ja.md` の手順で用意したリソース（`C:\root\files\resource`）と
`appsettings.json`（net10.0 版。雛形から作ったもの）、OpenTouryo のアセンブリ（`root\1_BuildAll.ps1` が取得する）。

```powershell
cd container\Stub
.\1_PublishStub.ps1                                    # publish と証明書（最初と、MPAS を更新したとき）
copy .env.sample my-stub.env                           # パラメタを写して直す（下の 2 節・3 節）
.\2_DockerComposeUp.bat my-stub.env                    # 起動（成果物がソースより古ければ警告する。#340）
.\3_DockerComposeDown.bat my-stub.env                  # 止めて消す（状態は残らない）
```

**起動と停止の手順の本体は `2_DockerComposeUp.ps1`・`3_DockerComposeDown.ps1`**（#401）。**`.bat` は、それを呼ぶだけ**（使い方は変わらない）。
**PowerShell から直に呼んでもよい**（`.\2_DockerComposeUp.ps1 my-stub.env`。Windows PowerShell 5.1・PowerShell 7 の両方で動く）。

### Linux（GitHub Actions の `ubuntu-latest` など。#401）

**`pwsh`（PowerShell 7）で `.ps1` を呼ぶ。** `.bat` は使わない。

```bash
cd container/Stub
pwsh ./1_PublishStub.ps1                                # publish と証明書（dotnet dev-certs https の書き出しだけで足りる。--trust は要らない）
cp .env.sample my-stub.env                              # パラメタを写して直す（下の 2 節。Linux では必ず直す値がある）
pwsh ./2_DockerComposeUp.ps1 ./my-stub.env              # 起動
pwsh ./3_DockerComposeDown.ps1 ./my-stub.env            # 止めて消す
```

- **既定値が Windows の手元向けのパラメタは、`.env` で差し替える**：`STUB_RESOURCE_DIR`（既定 `C:/root/files/resource`）と、`STUB_APPSETTINGS`（既定は開発者の手元の `appsettings.json`。**CI には無いので、使う側が用意した JSON を指す**。2 節・3 節）
- **確かめた範囲**（#401）：.NET SDK のコンテナ（Linux。`pwsh` 7.6）で、`1_PublishStub.ps1`（publish・証明書の書き出し・MTLS のフック）と `..\Common\CheckPublishFreshness.ps1` を動かした。
  起動・停止の `.ps1` は、`docker compose` に渡す引数と作業ディレクトリまでを確かめた（**Linux の Docker での実際の起動は確かめていない**。Windows では起動して Discovery が 200 を返すことを確かめた）

**起動の確認** : `https://localhost:44310/.well-known/openid-configuration` が 200 を返せばよい。

**このディレクトリに置く自分のファイルは `my-` で始める**（`my-stub.env`・`my-stub.json` など）。
**`.gitignore` 済みなので、テスト用の秘密を書いてもコミットされない。** 他の名前にすると追跡の対象になる。

## 2. パラメタ（`.env`）

**`docker compose --env-file <ファイル>` で渡す。** 書いていないキーは `docker-compose.yml` の既定値になる。
**相対パスは `container\Stub\`（`docker-compose.yml` の在る所）から見たもの。**

| キー | 既定 | 意味 |
|---|---|---|
| `STUB_PORT` | `44310` | ホストに公開するポート |
| `STUB_PUBLIC_URL` | `https://localhost:44310` | **公開 URL**（Discovery の各口がこれで書かれる）。**ポートを変えたら、ここも変える** |
| `STUB_ISSUER` | `https://localhost:44310` | **名乗る `iss`**。**RP の期待する issuer と揃える** |
| `STUB_APPSETTINGS` | `../../root/programs/MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/appsettings.json` | **アプリの設定の土台**（3 節）。**無ければ起動しない** |
| `STUB_SETTINGS` | `./appsettings.Stub.sample.json` | **アプリの追加の設定**（3 節）。土台に重ねて効く |
| `STUB_CERT_DIR` / `STUB_CERT_ENV_FILE` | `./cert` / `./cert/cert.env` | HTTPS の証明書（4 節） |
| `STUB_RESOURCE_DIR` | `C:/root/files/resource` | 署名鍵などのリソース（**Linux では必ず差し替える**。#401） |
| `STUB_MTLS_HOOK` | 空（受け付けない） | **クライアント証明書（MTLS）を受け付けるか**（4 節。`/hooks/MtlsTestHook.dll` で受け付ける。**テスト専用**） |

**管理者・テスト利用者・テスト用の口の開け閉めは、`.env` ではなく JSON の値を使う**（3 節）。

## 3. アプリの設定（JSON）

**2 つの JSON を重ねる**（後ろほど強い）。どちらも `appsettings.json` と同じ書き方で、**起動時にマウントするだけで、イメージには入らない。**

| 順 | ファイル | 既定 | コンテナでの名前 |
|---|---|---|---|
| 1 | `STUB_APPSETTINGS` | **開発者の手元の `appsettings.json`**（net10.0 版） | `appsettings.json`（イメージの中の雛形を覆う） |
| 2 | `STUB_SETTINGS` | `appsettings.Stub.sample.json` | `appsettings.Stub.json`（**書いたキーだけが変わる**） |

- **管理者（`AdministratorUID` / `AdministratorPWD`）・テスト利用者（`super_tanaka@example.com` / `tanaka@example.com` のパスワード `TestUserPWD`）・
  テスト用の口の開け閉め（`IsLockedDownTestEndpoints`）は、この JSON の値になる**
- **値はテスト専用にすること**（管理者・テスト利用者・`client_secret`）。**スタブには、手元の `appsettings.json` の値がそのまま効く**
- **`STUB_APPSETTINGS` のファイルが無いと、起動しない**（無いパスにディレクトリを作らせない）

**テストする RP / SP のクライアントは、ここで登録する**（`OAuth2ClientsInformation`。キーは 32 桁の 16 進の client_id）。

| 項目 | 意味 |
|---|---|
| `client_secret` | 秘密 |
| `redirect_uri_code` | 認可コード フローの戻り先。**登録値と 1 文字も違ってはならない** |
| `redirect_uri_token` | Implicit の戻り先（使わなければ `-`） |
| `redirect_uri_saml` | SAML2 の ACS（使わなければ省く）。**応答の `Audience` は ACS ではなく SP の entityID（要求の `Issuer`）**（#389）。**Open棟梁 の SP は `SpRp_Saml2SpEntityId` に、要求の `Issuer` と同じ値を設定する**（無いと `Audience` を ACS の URL と照合し、`AudienceMismatch` で断る。**Samples4SpRp のサンプルは、既定で設定済み**。OpenTouryo#708） |
| `client_name` | 名前 |

ほかの項目と、機能の切り替え（`EnableDynamicClientRegistration` など）は `root\13_CONFIGURATION.md` を参照。

**別の `appsettings.json` を土台にする**なら、`STUB_APPSETTINGS` にそのパスを書く。
ただし、**次の値は環境変数が勝つので、JSON に書いても変わらない。**

| 値 | 決めているもの |
|---|---|
| 公開 URL・`IssuerId` | `.env` の `STUB_*` |
| `UserStoreType` | **常に `mem`** |
| リソースのパス（19 件）と log4net の構成 | `..\Common\mpas-common.env`（`C:/root/files/...` をコンテナの `/resource` へ振り替える） |
| `DataProtectionKeyPath` | `/keys` |

**この 19 件のほかに Windows のパスを書いた設定があると、その機能はコンテナの中では動かない。**

> **`docker-compose.yml` の `environment` に在るキー（公開 URL・`iss` など）は、JSON では変えられない**
> （環境変数の方が強い）。**それらは `.env` で変える。**

## 4. 証明書

**既定は、ホストの開発用証明書**（`dotnet dev-certs`）を `1_PublishStub.ps1` が書き出したもの。
**同じホストで動くテストなら、警告なしで信頼できる**（作り直すなら `.\1_PublishStub.ps1 -NewCertificate`）。

**自分の証明書を使う**なら、`aspnetapp.pfx` を置いたディレクトリを `STUB_CERT_DIR` に、
`Kestrel__Certificates__Default__Password=<パスワード>` の 1 行を書いたファイルを `STUB_CERT_ENV_FILE` に指定する。

### クライアント証明書（MTLS。#351）

**既定では、クライアント証明書を受け付けない**（Kestrel が要求しない）。
**`tls_client_auth` や、証明書に縛ったトークン（RFC 8705）を試す RP**（Open棟梁 の Samples4SpRp など）**のときだけ**、パラメタで受け付けさせる。

```ini
# my-stub.env
STUB_MTLS_HOOK=/hooks/MtlsTestHook.dll
```

- **中身は E2E と同じテスト専用のフック**（`root\programs\Tests\MtlsTestHook`。`1_PublishStub.ps1` が `hooks\` に作る）。
  **アプリのコードは変えず、起動時に読ませる**（`DOTNET_STARTUP_HOOKS`）
- **発行元を問わずに証明書を受け付ける。** アプリは Subject と登録の `tls_client_auth_subject_dn` の一致だけを見るので、
  **同じ Subject の証明書なら誰でも通る。テストのスタブ以外で使わないこと**
  （フック自身も、`ASPNETCORE_ENVIRONMENT` が `Development`・`Stub` でなければ何もしない）
- **要求するだけで、必須にはしない**（`AllowCertificate`）。証明書を出さない RP は、これまでどおり通る

**確かめ方**（手で。**証明書は `SpRp_ClientCertPfxFilePath` のもの**（`CN=MPAS Test Client`。パスワードは `SpRp_ClientCertPfxPassword`）を使う）：

1. `tls_client_auth` のクライアントを、追加の設定（`STUB_SETTINGS` の JSON。`my-stub.json` など）に登録する

   ```json
   "OAuth2ClientsInformation": {
     "57ab0000000000000000000000000002": {
       "redirect_uri_code": "-",
       "redirect_uri_token": "-",
       "client_name": "StubMtlsClient",
       "token_endpoint_auth_method": "tls_client_auth",
       "tls_client_auth_subject_dn": "CN=MPAS Test Client"
     }
   }
   ```

2. `STUB_MTLS_HOOK` を書いて起動し、**証明書を付けて** `client_credentials` でトークンを取る（PowerShell 5.1・7 のどちらでも）

   ```powershell
   $pfx  = 'C:\root\files\resource\X509\SHA256RSAClientCert.pfx'
   $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx, (Read-Host 'pfx のパスワード'))
   $body = @{ grant_type = 'client_credentials'; client_id = '57ab0000000000000000000000000002' }
   Invoke-RestMethod -Method Post -Uri https://localhost:44310/token -Body $body -Certificate $cert
   ```

   **`access_token` が返り、そのペイロードの `cnf` に `x5t#S256`（証明書の拇印）が入っていればよい**（RFC 8705 §3.1）

3. **`-Certificate` を外すと `invalid_client`**（認証の手段が無い）。**`STUB_MTLS_HOOK` を空にして起動し直すと、証明書を付けても `invalid_client`**（Kestrel が受け取らない）

## 5. 他のリポジトリから使う

**起動・停止は `2_DockerComposeUp.ps1`・`3_DockerComposeDown.ps1` を呼ぶのがよい**（Windows・Linux とも。publish の新しさの確認も行う。#401）。**起動の手順を使う側に写さない**（#340）。

```powershell
pwsh C:\MultiPurposeAuthSite\container\Stub\2_DockerComposeUp.ps1 .\mpas-stub.env     # 相対パスは、呼んだ場所から見たもの
```

**`-f` で `docker-compose.yml` を指せば、どこからでも起動できる。** パラメタのファイルは、使う側のリポジトリに置いてよい。

```powershell
docker compose -f C:\MultiPurposeAuthSite\container\Stub\docker-compose.yml --env-file .\mpas-stub.env up -d --build
```

**`--env-file` の中の相対パスは `container\Stub\` から見たもの**なので、使う側のファイル（`STUB_SETTINGS` など）は**絶対パス**で書く。
**同じホストで 2 つ以上動かす**なら、`-p <プロジェクト名>` と `STUB_PORT` を分ける（鍵の置き場 `keys\` は共有になる）。

## 6. 知っておくこと

| 項目 | 内容 |
|---|---|
| **状態は残らない** | `UserStoreType=mem`。**再起動で、利用者・同意・セッション・管理画面で足した登録が消える**（テストのたびにまっさらで始まる） |
| **net10.0 版だけ** | net48 版に固有の振る舞いは再現しない |
| **コンテナ間** | **別のコンテナで動く RP からは `localhost:44310` に届かない**（証明書の名前も合わない）。`..\E2E\docker-compose.yml` の上流・下流のように、宛先と公開 URL を分ける工夫が要る |
| **異常系** | 本物の IdP なので、任意のエラー応答は返せない（同意の拒否・`prompt=none`・期限切れなど、自然に出るものは出せる） |
| **イメージの中身** | **`appsettings.json` は雛形**（開発者の手元の設定は入らない。起動時にマウントして覆う）。署名鍵などもマウントで渡し、イメージに焼かない |
