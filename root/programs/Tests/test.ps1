<#
.SYNOPSIS
    E2E テストを実行する。必要なら対象のサイトを起動してから実行する。

.DESCRIPTION
    テストは「動いているサイト」を HTTP で叩く。したがって、実行前に
    テスト対象が起動している必要がある。

    -Launch を付けると、**net10.0 版と net48 版の両方を起動**し、
    テストの後に停止する。

      net10.0 版 : Kestrel        既定 https://localhost:44300
      net48 版   : IIS Express    既定 https://localhost:44302

    **ID 連携の上流（https://localhost:44301）と別のサイトの下流も、1 つずつ起動する**（#465）。
    SameSite の「サイト」はポートを含まないので、localhost の下流は上流と同じサイトになる。
    **127.0.0.1 で開けば別のサイト**になり、上流からの戻りの POST が別のサイトから届く
    （RT-449.1・RT-457.1 の「別のサイト」のケースが使う。ほかのテストは使わない）。

      net10.0 版 : Kestrel        既定 https://127.0.0.1:44306（-CrossSiteUrl）
      net48 版   : IIS Express    既定 https://127.0.0.1:44307（-NetFxCrossSiteUrl）

    ** なぜ URL を合わせる必要があるか **

    アプリ同梱の自己テスト（FAPI2 / CIBA / Device AuthZ）は、サーバ自身が
    「構成ファイルに書かれた URL」へ HTTP で折り返す。
    叩き先と構成が食い違うと、その折り返しが接続不能になり HTTP 500 になる。

    また、認証まわりの Cookie は SameSite=None で発行されるため、
    ** http では保持されない。** max_age を使うフロー（FAPI2）は
    auth_time Cookie を見るので、https で動かす必要がある。

    ** どうやって合わせるか **

    構成ファイルを書き換えずに、**環境変数で上書きする。**
    Open棟梁 の GetConfigParameter は、appSettings の FxContainerization が
    ON のとき、設定ファイルより環境変数を優先する（net48 / net10.0 の両方）。

      OAuth2AuthorizationServerEndpointsRootURI
      OAuth2ClientEndpointsRootURI

    キー名がそのまま環境変数名になる（接頭辞は付かない）。
    このため、**net48 版を app.config の URL に置く必要はない。**
    別ポートへ寄せられるので、net10.0 版と URL が衝突しない。

.PARAMETER UserStoreType
    サイトが使う UserStore の種類（mem / sql / ora / npg）。既定は mem。

    ** 既定を mem のままにしている理由 **

    sql / ora / npg は、対応する DBMS が動いていることが前提になる。
    既定を変えると、DBMS の無い環境で E2E が回らなくなる。

    ** 切り替えるときに要るもの **

    接続文字列。-ConnectionString で渡すか、環境変数で渡す。

      sql : MPAS_CONNSTR_SQL   （キー名 ConnectionString_SQL）
      ora : MPAS_CONNSTR_ODP   （キー名 ConnectionString_ODP）
      npg : MPAS_CONNSTR_NPS   （キー名 ConnectionString_NPS）

    **スクリプトに既定値を書かない。** 書いたものは事実上の資格情報になる。

    ** 事前に要ること **

    対象の DBMS に、空のデータベース（スキーマ）と
    files/resource/MultiPurposeAuthSite/Sql/<dbms>/Create_UserStore.sql の実行。
    ロール・管理者・テスト ユーザは、**初回の /Account/Login でサイトが作る**
    （CreateData が Roles の件数で初期化済みかを判定する）。

    ** net48 は npg を選べない **

    Npgsql の参照が #if NETCORE で囲まれているため、net48 版は PostgreSQL を使えない。
    -UserStoreType npg のときは、net48 版を起動しない（その分は Skip）。

.PARAMETER ConnectionString
    -UserStoreType が mem 以外のときに使う接続文字列。
    省略した場合は、上記の環境変数から読む。

.PARAMETER NoStoreContainer
    **container\Store\ の DB コンテナを、起動も停止もしない。**

    既定では、-UserStoreType が mem 以外のとき、**接続文字列が container\Store\ の
    ポート（1434 / 1522 / 5433）を指していれば、その DB コンテナを起動し、
    終わったら停止する**（3 つ同時に起動するとメモリを使い切るため。
    container\Store\docker-compose.yml の「メモリの節約」）。

    **自分が起動したものだけを止める。** 既に起動していれば、そのまま残す。

    **接続文字列が container\Store\ のポートを指していなければ、何もしない**
    （手動確認の LocalServicesOnDocker は既定ポートなので、自動で対象外になる）。
    このスイッチは、それでも触らせたくないときに使う。

.PARAMETER Launch
    net10.0 版と net48 版を起動してからテストする。

.PARAMETER Url
    net10.0 版が待ち受ける URL（既定 https://localhost:44300）。

.PARAMETER NetFxUrl
    net48 版が待ち受ける URL（既定 https://localhost:44302）。
    44300〜44399 は IIS Express の開発用証明書が http.sys に登録済み。

.PARAMETER CrossSiteUrl
    ID 連携の上流と別のサイトにした net10.0 版が待ち受ける URL（既定 https://127.0.0.1:44306。#465）。
    **上流（localhost）と別のホストにすること。** 同じホストでは、別のサイトにならない。

.PARAMETER NetFxCrossSiteUrl
    ID 連携の上流と別のサイトにした net48 版が待ち受ける URL（既定 https://127.0.0.1:44307。#465）。
    IIS Express は、バインドのホスト名を 127.0.0.1 にして受ける（管理者は要らない）。

.PARAMETER NoNetFx
    net48 版を起動しない。その分のテストは Skip される。
    **Linux（PowerShell 7 の $IsLinux）では、付けなくても立つ**（net48 版・IIS Express は Windows だけ。#435）。

.PARAMETER NetFxMtls
    net48 版でも mTLS のテスト（FA-6）を回す（#226）。**準備が要る**（14_TESTING.md「net48 版の mTLS」）。
    IIS Express にクライアント証明書を要求させ（sslFlags="Ssl, SslNegotiateCert"）、
    テストは CurrentUser\My に用意した証明書を使う。
    IIS は信頼できない証明書をアプリより前で 403.16 として断るので、
    **発行元（テスト用 CA）を、コンピューターの信頼されたルートに入れておく必要がある**（管理者権限）。
    付けなければ、FA-6 は net10.0 版だけを測る（net48 版のケースは作らない。Skip にもならない）。

.PARAMETER ShortLifetimes
    **有効期限のテスト（RT-188・RT-483）専用。** 認可コード・Request Object・refresh_token・
    device_code・auth_req_id の寿命と、サインインのセッションの絶対の上限をごく短くしてサイトを起動する（#188・#483・#568）。

    **-Filter と併せて使うこと。** 寿命が短いので、他のテストは落ちる。
      .\test.ps1 -Launch -ShortLifetimes -Filter "FullyQualifiedName~LifetimeTests"

    付けなければ、有効期限のテストはケースを作らない（Skip にもならない）。

.PARAMETER DPoPNonce
    **DPoP の nonce のテスト（RT-311.13 / RT-311.14）専用。**
    **nonce を要求する設定（EnableDPoPNonce）でサイトを起動する**（#311 の段階 4）。

    **-Filter と併せて使うこと。** **nonce を知らない証明は全部断られる**ので、
    他の DPoP のテストは落ちる。
      .	est.ps1 -Launch -DPoPNonce -Filter "FullyQualifiedName~DPoPNonceTests"

    付けなければ、nonce のテストはケースを作らない（Skip にもならない）。

.PARAMETER NoImplicit
    **Implicit を閉じた配備のテスト（RT-314）専用。**
    **`EnableImplicitGrantType` を false にしてサイトを起動する**（#314）。

    **-Filter と併せて使うこと。** Implicit / Hybrid（`token` を含むもの）のテストは落ちる。
      .\test.ps1 -Launch -NoImplicit -Filter "FullyQualifiedName~ImplicitDisabledTests"

    付けなければ、このテストはケースを作らない（Skip にもならない）。

.PARAMETER LockedDown
    **テスト用の口を閉じた配備のテスト（RT-431）専用。**
    **`IsLockedDownTestEndpoints` を true にしてサイトを起動する**（#431）。

    **-Filter と併せて使うこと。** 自己テスト・Logout の受信箱などを使うテストは落ちる。
      .\test.ps1 -Launch -LockedDown -Filter "FullyQualifiedName~LockedDownTests"

    付けなければ、このテストはケースを作らない（Skip にもならない）。

.PARAMETER NoWebUI
    ブラウザで測るもの（`Tests/WebUI`。識別子 UI-n.n）を走らせない。
    既定では走らせる（ブラウザが無ければ Skip する）。

.PARAMETER Filter
    dotnet test の --filter に渡す式。

.PARAMETER Coverage
    サイト（net10.0 版・net48 版）のコード カバレッジを取る（#294。-Launch と一緒に使う）。
    dotnet-coverage（root\dotnet-tools.json のローカル ツール）でサイトを包んで起動し、
    止めるときに Cobertura 形式で書き出させ、ReportGenerator で HTML にする。
    出力は LogDir\coverage（report\index.html と report\Summary.txt）。
    **XPlat Code Coverage（coverlet.collector）では、サイトは測れない**
    （dotnet test の中で読み込まれたコードしか数えない。サイトは別のプロセスである）。
    **Linux では使えない**（起動に cmd.exe、子のプロセスを辿るのに Win32_Process を使う。#435）。

.PARAMETER LogDir
    サイトの起動ログ（MpasSite.*.log / IisExpress.*.log）の出力先。
    既定は E2ETests\Result（.gitignore 済み）。

.PARAMETER TrxPath
    テスト結果を TRX（XML）でも書き出す先。
    上位の ..\..\2_RunAllTests.ps1 が集計に使う。

    コンソール出力の集計行（"テストの合計数: ..."）はロケールで変わるため、
    機械で読むときはこちらを使う。

.EXAMPLE
    .\test.ps1 -Launch
    .\test.ps1 -Launch -NoNetFx
    .\test.ps1 -Filter "FullyQualifiedName~RequestObjectTests"
    .\test.ps1 -Launch -NetFxMtls -Filter "FullyQualifiedName~MtlsTests"
    .\test.ps1 -Launch -ShortLifetimes -Filter "FullyQualifiedName~LifetimeTests"

.EXAMPLE
    # SQL Server のストアで回す（接続文字列は環境変数から）
    $env:MPAS_CONNSTR_SQL = 'Data Source=localhost;Initial Catalog=UserStore;User ID=sa;Password=***;'
    .\test.ps1 -Launch -UserStoreType sql

.EXAMPLE
    # PostgreSQL のストアで回す（net48 版は自動的に Skip される）
    .\test.ps1 -Launch -UserStoreType npg -ConnectionString 'HOST=localhost;DATABASE=UserStore;USER ID=postgres;PASSWORD=***'
#>
[CmdletBinding()]
param(
    [switch] $Launch,
    [ValidateSet('mem', 'sql', 'ora', 'npg')]
    [string] $UserStoreType = 'mem',
    [string] $ConnectionString,
    [switch] $NoStoreContainer,
    [string] $Url = 'https://localhost:44300',
    [string] $NetFxUrl = 'https://localhost:44302',
    [string] $CrossSiteUrl = 'https://127.0.0.1:44306',
    [string] $NetFxCrossSiteUrl = 'https://127.0.0.1:44307',
    [switch] $NoNetFx,
    [switch] $NetFxMtls,
    [switch] $ShortLifetimes,
    [switch] $DPoPNonce,
    [switch] $NoImplicit,
    [switch] $LockedDown,
    [switch] $NoWebUI,
    [switch] $Coverage,
    [string] $Filter,
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Debug',
    [string] $TrxPath,
    [string] $LogDir
)

$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------
# パスの既定値は、param() ではなく本体で決める
# ------------------------------------------------------------------
# **$PSScriptRoot を param() の既定値で使わない。**
# [CmdletBinding()] を付けたスクリプトを Windows PowerShell 5.1 で
# -File 起動すると、既定値を評価する時点では $PSScriptRoot が空で、
#   Join-Path : Cannot bind argument to parameter 'Path' because it is an empty string.
# になる（[CmdletBinding()] が無ければ入る。PowerShell 7 では両方とも入る）。
#
# 0_RunAll.ps1 から & で呼ぶ分には呼び出し元の値が見えるため表面化せず、
# **単体で -File 起動したときだけ落ちる。**
# ------------------------------------------------------------------

if (-not $LogDir) {
    $LogDir = Join-Path $PSScriptRoot 'E2ETests\Result'
}

# ------------------------------------------------------------------
# Linux で回す（#435）
# ------------------------------------------------------------------
# **net10.0 版だけを起動する。** net48 版（IIS Express）は Windows だけなので、その分は Skip になる。
#   **$IsLinux は PowerShell 7 だけの変数**で、5.1 では $null（＝ Windows として振る舞う）。
#   **パスは Join-Path で作る**（Linux の pwsh は、子の `\` を `/` に直す。SDK のコンテナの pwsh で確かめた）。
$script:OnLinux = [bool] $IsLinux

if ($script:OnLinux) {
    if ($Coverage) {
        throw '-Coverage は Linux では使えません（起動に cmd.exe、子のプロセスを辿るのに Win32_Process を使う）。'
    }
    if ($Launch -and -not $NoNetFx) {
        Write-Host 'Linux なので、net48 版は起動しません（その分は Skip）。' -ForegroundColor Yellow
        $NoNetFx = $true
    }
}

# ------------------------------------------------------------------
# container\Store\ の DB コンテナ（#305 の後）
# ------------------------------------------------------------------
# **DB を 3 つ同時に起動すると、Docker の VM がメモリを使い切って固まることがある。**
#   **使うストアの DB だけを、テストの間だけ起動する**
#   （container\Store\docker-compose.yml の「メモリの節約」。方針は LocalServicesOnDocker の CHEATSHEET）。
#
# **自分が起動したものだけを止める。** **人が自分で上げていた DB は、そのまま残す。**
#
# **対象かどうかは、接続文字列のポートで決める**（container\Store\ は +1 にしてある）。
#   **既定ポート（＝ 手動確認の LocalServicesOnDocker）なら、触らない。**

$script:StoreDir = Join-Path `
    (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'container\Store'

function Get-StorePortFromConnStr
{
    param([string] $UserStoreType, [string] $ConnStr)

    if (-not $ConnStr) { return $null }

    #  **方言ごとに書き方が違う。**
    #    sql : Data Source=localhost,1434
    #    ora : Data Source=localhost:1522/FREEPDB1
    #    npg : PORT=5433
    switch ($UserStoreType)
    {
        'sql' { if ($ConnStr -match 'Data\s*Source\s*=\s*[^;,]+,\s*(\d+)') { return [int] $Matches[1] } }
        'ora' { if ($ConnStr -match 'Data\s*Source\s*=\s*[^;:]+:\s*(\d+)')  { return [int] $Matches[1] } }
        'npg' { if ($ConnStr -match '(?i)(^|;)\s*PORT\s*=\s*(\d+)')         { return [int] $Matches[2] } }
    }

    return $null
}

function Test-StorePort
{
    param([int] $Port)

    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async  = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        $opened = $async.AsyncWaitHandle.WaitOne(1000)

        if ($opened) { $client.EndConnect($async) }

        $client.Close()
        return $opened
    }
    catch {
        return $false
    }
}

function Invoke-StoreDocker
{
    param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $DockerArgs)

    #  **container\Store\ で実行する。** docker-compose.yml を見つけるため
    #  （プロジェクト名は、その name: で mpas-store に決まる。#318）。
    #  **profiles が付いたサービスは、名前を明示すれば起動できる**（--profile は要らない）。
    #
    #  **ここだけ $ErrorActionPreference を Continue にする。**
    #    **docker compose は進捗を標準エラーへ書く。** Windows PowerShell 5.1 では、それが
    #    `Stop` の例外になり、コンテナを作るときに止まる（7 では止まらない。#324）。
    Push-Location $script:StoreDir
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        return (& docker @DockerArgs 2>&1 | Out-String)
    }
    finally {
        $ErrorActionPreference = $eap
        Pop-Location
    }
}

function Start-StoreContainer
{
    param([string] $Service, [int] $Port, [string] $Name)

    if (Test-StorePort -Port $Port) {
        Write-Host ("  {0} は既に起動しています（このテストでは止めません）。" -f $Name) -ForegroundColor Yellow
        return $false
    }

    Write-Host ("  {0} のコンテナを起動します（docker compose up -d {1}）..." -f $Name, $Service) `
        -ForegroundColor Cyan

    #  **起動した時刻を控える**（ログを「ここから後」だけ見るため）。
    #    **docker compose logs は、再起動をまたいで前回の分も残る** —
    #    **前回の "done." を見て即座に先へ進んでしまった**（実測で踏んだ）。
    #    **2 秒戻す**のは、ホストとデーモンの時計のずれを見込んで。
    $script:StoreSince = (Get-Date).ToUniversalTime().AddSeconds(-2).ToString('yyyy-MM-ddTHH:mm:ssZ')

    $out = Invoke-StoreDocker 'compose' 'up' '-d' $Service

    if ($LASTEXITCODE -ne 0) {
        throw ("DB コンテナの起動に失敗しました（{0}）。`n{1}" -f $Service, $out)
    }

    return $true
}

function Wait-Store
{
    param([string] $Service, [int] $Port, [string] $Name,
          [string] $Since, [int] $TimeoutSeconds = 900)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    Write-Host ("  {0} が使えるようになるのを待ちます..." -f $Name) -ForegroundColor Cyan

    while ((Get-Date) -lt $deadline) {

        switch ($Service)
        {
            'oracle' {
                #  **healthcheck を見る**（compose の healthcheck は oracle にだけ在る）。
                #    **ポートが開いても、DB はまだ初期化中のことがある。初回は数分かかる。**
                $id = (Invoke-StoreDocker 'compose' 'ps' '-q' $Service).Trim()

                if ($id) {
                    $health = (& docker inspect $id --format '{{.State.Health.Status}}' 2>&1 | Out-String).Trim()

                    if ($health -eq 'healthy')   { Write-Host '    使えます。' -ForegroundColor Green; return }
                    if ($health -eq 'unhealthy') { throw ("{0} が unhealthy になりました。" -f $Name) }
                }
            }

            'sqlserver' {
                #  **ポートが開いただけでは足りない。**
                #    **init/0_start-up.sh は sqlservr と並行に走る**ので、
                #    **DDL が流れ終わる前にテストを始めると落ちる。**
                #    **しかも 1_Create_UserStore.sql は破壊的で、起動の度に
                #    UserStore を DROP して作り直す** — **待たないと、サイトの初期化と衝突する。**
                #
                #  **ログは「起動した時刻から後」だけを見る**（$Since）。
                #    **docker compose logs は再起動をまたいで残る**ので、
                #    **全部を見ると前回の "done." で通ってしまう**（実測で踏んだ）。
                #    **自分で起動していないとき（$Since が空）は、ポートだけを見る。**
                if (Test-StorePort -Port $Port) {

                    if (-not $Since) {
                        Write-Host '    使えます（既に起動していたので、ログは見ません）。' -ForegroundColor Green
                        return
                    }

                    $log = Invoke-StoreDocker 'compose' 'logs' '--since' $Since $Service

                    if ($log -match 'done\.') { Write-Host '    使えます。' -ForegroundColor Green; return }
                    if ($log -match 'did not accept logins') {
                        throw ("{0} がログインを受け付けませんでした。" -f $Name)
                    }
                }
            }

            default {
                #  **postgres は、初期化 SQL が終わってから外の接続を受ける**
                #    （公式イメージの entrypoint が、初期化中は Unix ソケットだけで動かす）。
                #    **ポートが開けば、DDL は流れ終わっている。**
                if (Test-StorePort -Port $Port) { Write-Host '    使えます。' -ForegroundColor Green; return }
            }
        }

        Start-Sleep -Seconds 5
    }

    throw ("{0} が {1} 秒以内に使える状態になりませんでした。" -f $Name, $TimeoutSeconds)
}

function Stop-StoreContainer
{
    param([string] $Service, [string] $Name)

    Write-Host ("  {0} のコンテナを停止します（docker compose stop {1}）..." -f $Name, $Service) `
        -ForegroundColor Cyan

    $null = Invoke-StoreDocker 'compose' 'stop' $Service
}

# ------------------------------------------------------------------
# UserStore の切り替え（#207）
# ------------------------------------------------------------------
# 設定ファイルは書き換えない。**環境変数で上書きする**（FxContainerization=ON）。
# キー名がそのまま環境変数名になるので、ConnectionString_* を直接渡せる。
#
# **接続文字列の既定値は持たない。** 引数か環境変数で受ける。
#
# **Service / Port は container\Store\docker-compose.yml のもの**（#305 の後）。
#   **接続文字列がこのポートを指していれば、その DB コンテナを都度 起動・停止する。**
#   **指していなければ触らない**（手動確認の LocalServicesOnDocker は既定ポート）。
$storeKeys = @{
    'sql' = @{ Key = 'ConnectionString_SQL'; Env = 'MPAS_CONNSTR_SQL'; Name = 'SQL Server'; Service = 'sqlserver'; Port = 1434 }
    'ora' = @{ Key = 'ConnectionString_ODP'; Env = 'MPAS_CONNSTR_ODP'; Name = 'Oracle';     Service = 'oracle';    Port = 1522 }
    'npg' = @{ Key = 'ConnectionString_NPS'; Env = 'MPAS_CONNSTR_NPS'; Name = 'PostgreSQL'; Service = 'postgres';  Port = 5433 }
}

$storeConnKey = $null
$storeConnStr = $null

# **都度 起動・停止する DB コンテナ**（#305 の後。mem のときと、対象外のときは $null）。
$storeService = $null
$storePort    = $null
$storeStarted = $false

if ($UserStoreType -ne 'mem') {

    $info = $storeKeys[$UserStoreType]
    $storeConnKey = $info.Key

    # 引数が優先。無ければ環境変数。
    $storeConnStr = $ConnectionString
    if (-not $storeConnStr) {
        $storeConnStr = [Environment]::GetEnvironmentVariable($info.Env)
    }

    if (-not $storeConnStr) {
        throw ("-UserStoreType {0}（{1}）には接続文字列が要ります。" -f $UserStoreType, $info.Name) `
            + "`n  -ConnectionString で渡すか、環境変数 $($info.Env) に設定してください。" `
            + "`n  **スクリプトに既定値は持たせていません**（資格情報になるため）。"
    }

    Write-Host ("UserStore : {0}（{1}）" -f $UserStoreType, $info.Name) -ForegroundColor Cyan
    Write-Host ("  接続文字列は {0} として渡します（内容は表示しません）。" -f $storeConnKey)

    # **container\Store\ の DB コンテナを、都度 起動・停止するか**（#305 の後）。
    #   **接続文字列から読めたポートが container\Store\ のものなら、対象にする。**
    #   **読めない（＝ 既定ポート）/ 違う番号なら、別の DBMS を指している**ので触らない。
    if (-not $NoStoreContainer) {

        $foundPort = Get-StorePortFromConnStr -UserStoreType $UserStoreType -ConnStr $storeConnStr

        if ($foundPort -eq $info.Port) {
            $storeService = $info.Service
            $storePort    = $info.Port
            Write-Host ('  DB コンテナ : {0}（ポート {1}）を、このテストの間だけ起動します。' -f $storeService, $storePort) -ForegroundColor Cyan
        }
        elseif ($null -eq $foundPort) {
            Write-Host '  接続文字列にポートがありません（既定ポート）。' -ForegroundColor Yellow
            Write-Host '    container\Store\ の DB ではないと判断し、コンテナは触りません。' -ForegroundColor Yellow
        }
        else {
            Write-Host ('  接続文字列のポートは {0} で、container\Store\ の {1} ではありません。' -f $foundPort, $info.Port) -ForegroundColor Yellow
            Write-Host '    コンテナは触りません。' -ForegroundColor Yellow
        }
    }

    # **net48 は PostgreSQL を選べない。** Npgsql の参照が #if NETCORE で囲まれている。
    if ($UserStoreType -eq 'npg' -and -not $NoNetFx) {
        Write-Host '  net48 版は PostgreSQL を使えないため、起動しません（その分は Skip）。' -ForegroundColor Yellow
        $NoNetFx = $true
    }
}

$programs = Split-Path -Parent $PSScriptRoot
$csproj   = Join-Path $PSScriptRoot 'E2ETests\E2ETests.csproj'
$coreDir  = Join-Path $programs 'MultiPurposeAuthSiteCore\MultiPurposeAuthSiteCore'
$netFxDir = Join-Path $programs 'MultiPurposeAuthSite\MultiPurposeAuthSite'
#  **Linux では $env:ProgramFiles が無い**（Join-Path が null で落ちる）。net48 版は起動しないので、空にしておく（#435）
$iisExe   = $null
$iisTmpl  = $null
if ($env:ProgramFiles) {
    $iisExe   = Join-Path $env:ProgramFiles 'IIS Express\iisexpress.exe'
    $iisTmpl  = Join-Path $env:ProgramFiles 'IIS Express\config\templates\PersonalWebServer\applicationhost.config'
}

# ------------------------------------------------------------------
# 起動を待つ
# ------------------------------------------------------------------
# **開発用の自己署名証明書を通す方法を、5.1 と 7 で分ける。**
# 同じ書き方で両方を通せなかった。この環境で実測した結果は次のとおり。
#
#   方法                                    5.1   7
#   --------------------------------------  ----  ----
#   Invoke-WebRequest                       NG    OK  （7 は -SkipCertificateCheck）
#   HttpWebRequest + ServicePointManager    OK    NG
#   HttpWebRequest + 個別のコールバック     -     NG
#   HttpClient + コールバック               NG    OK
#
#   5.1 の NG : 「接続が切断されました: 送信時に、予期しないエラーが発生しました。」
#
# **5.1 の証明書検証コールバックは、コンパイルしたデリゲートにすること**（#226）。
# スクリプト ブロックだと、クライアント証明書のネゴシエーション時に別スレッドから呼ばれ、実行できない。
#   7   の NG : 「The SSL connection could not be established」
#
# 生の SslStream は 5.1 でも 1.2 / 1.3 の両方で成功するので、
# **TLS そのものの問題ではない。**
# 版差の原因を追うより、それぞれで通ることを確認した方法を使う。
# **software_statement の発行者（#307 の段階 4）。**
#   **E2E は、この iss で statement に署名する**（RT-307.18 〜 .21）。
#   **署名鍵は SpRp_RsaPfxFilePath**（JwsSigner.SignRS256）なので、
#   **サイトには、その対の .cer を「発行者の検証鍵」として渡す。**
#
#   **雛形の既定は空**（＝ software_statement を受け付けない）なので、
#   **テストでは、ここで渡して有効にする。**
#   **渡さないと RT-307.18 〜 .21 は Skip になる**（-Launch でないときも同じ）。
#
#   **証明書のフォルダは、net10.0 版の構成ファイルの RsaCerFilePath（空なら SpRp_RsaCerFilePath）が在るフォルダ**（#435）。
#   **Linux では C:/root/files/resource/X509 ではない**（New-E2ESettings.ps1 -ResourceDir で置き換える）ので、直書きしない。
#   **テストの AppConfig.X509Path と同じ決め方**（区切りは `/`）。構成ファイルが読めなければ、以前の直書きの値に倒す。
function Get-X509Dir
{
    $cfg = Join-Path $coreDir 'appsettings.json'
    if (Test-Path $cfg) {
        foreach ($key in 'RsaCerFilePath', 'SpRp_RsaCerFilePath') {
            foreach ($line in [IO.File]::ReadAllLines($cfg)) {
                if ($line -match '^\s*//') { continue }
                if ($line -match ('"' + $key + '"\s*:\s*"([^"]+)"')) {
                    $p = $Matches[1].Replace('\', '/')
                    return $p.Substring(0, $p.LastIndexOf('/'))
                }
            }
        }
    }
    return 'C:/root/files/resource/X509'
}
$script:X509Dir = Get-X509Dir

$script:SoftwareStatementIssuerKey = 'e2e_vendor'
$script:SoftwareStatementIssuer    = 'https://vendor.opentouryo.com'
# **証明書は 2 本渡す**（#307 の段階 6 の (D)）。
#   **発行者の鍵の入れ替えを測るため** — **新旧を並べた状態**を作る。
#   **1 本目** : `SpRp_RsaPfxFilePath` の対（**既存の `RT-307.18` 〜 `.21` が使う**）
#   **2 本目** : `RsaPfxFilePath` の対（**`RT-307.26` が、こちらで署名する**）
#   **区切りは空白**（`PreviousSigningCerFilePaths` と同じ流儀）。
#
#   **`SHA256RSAClientCert.cer` は使えない** — **リポジトリには在るが、
#   配備側（C:/root/files/resource/X509）に配られていない**（実測で踏んだ）。
#   **サイトが読むのは配備側**なので、**配られているものから選ぶこと。**
$script:SoftwareStatementCer       = ($script:X509Dir + '/SHA256RSA_Client.cer ') `
    + ($script:X509Dir + '/SHA256RSA_Server.cer')
$script:SoftwareStatementAlg       = 'RS256'

# **発行者に許す範囲**（#307 の段階 6 の (A)）。
#   **既存のケースが登録するのは `openid` と `openid email` だけ**（実測で確かめた）なので、
#   **上限はそこまでに絞る** — **広く取ると「範囲の外」が無くなり、`RT-307.25` が測れない。**
#   **grant_types は、既存のケースが登録する 3 つを含める**
#   （`authorization_code` / `refresh_token` / device_code）。
$script:SoftwareStatementAllowedScope = 'openid email'
$script:SoftwareStatementAllowedGrantTypes =
    'authorization_code refresh_token urn:ietf:params:oauth:grant-type:device_code'


# **テストで使うクレームの対応付け（#230）。**
#   キーはクレーム名（address.<副フィールド> と書くと address オブジェクトを組み立てる）、
#   値は UnstructuredData の中のキー（usd1 / usd2 は /Manage/AddUnstructuredData で入れられる）
#   または user:<項目>。**両サイトへ同じ内容を差し込む**（RT-230 が参照する）。
$script:UserClaimsMapping = [ordered]@{
    # **画面（usd1 / usd2）から入れた値を測る分**（#230。RT-230.*）。
    #   **ここは標準クレームの名前に変えない。** 管理画面で入れられるのは この 2 欄だけなので、
    #   変えると「画面から入れた値が返る」経路を測れなくなる（#261 の判断）。
    'name'                = 'usd1'
    'address.locality'    = 'usd2'
    # **ApplicationUser から直に取る分**（#151 の段階 1）。
    'preferred_username'  = 'user:UserName'
    # **仕込んだ標準クレームを測る分**（#261。2 人目の利用者の UnstructuredData）。
    #   キー名とクレーム名が同じなので、対応付けは素直に 1 対 1 になる。
    'given_name'          = 'given_name'
    'family_name'         = 'family_name'
    'nickname'            = 'nickname'
    'profile'             = 'profile'
    'picture'             = 'picture'
    'website'             = 'website'
    'gender'              = 'gender'
    'birthdate'           = 'birthdate'
    'zoneinfo'            = 'zoneinfo'
    'locale'              = 'locale'
    'updated_at'          = 'updated_at'
    'address.formatted'   = 'address.formatted'
    'address.street_address' = 'address.street_address'
    'address.region'      = 'address.region'
    'address.postal_code' = 'address.postal_code'
    'address.country'     = 'address.country'
}

# **テスト利用者の接尾辞（#260）。**
#   **2 つのサイトを同時に立てるので、DB ストアでは 1 つの DB を共有する。**
#   分けないと、**同じ利用者の DeviceToken / UnstructuredData を書き換え合って**
#   間欠で落ちる（RT-230.* / RT-233.* / EX-8.*）。
#   **mem では各サイトが自前のストア（プロセス内）を持つので、もともと起きない。**
#
#   サイト側は appSettings の TestUserSuffix として読み（種データの名前に付く）、
#   テスト側は MPAS_<対象>_TESTUSER_SUFFIX として読む（同じ値を見る）。
#   **上流（ID フェデレーションの IdP）には渡さない。** 別の DB なので分ける必要が無く、
#   渡すと「上流に居ない利用者」でサインインしようとして落ちる。
$script:TestUserSuffixCore  = '_core'
$script:TestUserSuffixNetFx = '_netfx'
#   **上流と別のサイトにした下流**（#465）。**DB ストアでは同じ DB を共有する**ので、ここでも分ける。
$script:TestUserSuffixCoreXs  = '_core_xs'
$script:TestUserSuffixNetFxXs = '_netfx_xs'

# **client_credentials から動的登録を叩くクライアント（#307 の段階 5-b）。**
#   **ROPC を開けずに `/register` を叩く経路**を測るために渡す。
#
#   | | |
#   |---|---|
#   | **`…Dcr` の方** | **`scope` に専用 scope ＋ `owner`**（**所有者が決まる**） |
#   | **`…DcrNoOwner` の方** | **`scope` だけ。`owner` が無い**（**所有者が決まらない** → `403`） |
#
#   **net10.0 にだけ渡す。** **net10.0 は「節」として読む**ので
#   **クライアントを 1 件ずつ足せる**が、**net48 は 1 本の JSON 文字列**で、
#   **足すと既存のクライアントを全て置き換えてしまう。**
#   **net48 では `RT-307.23` / `.24` を Skip する**（`RT-307.15` と同じ作法）。
#
#   **所有者は、この測定のための専用の利用者**（`e2e_dcr_owner` ＋ 接尾辞）。
#   **テストが作って、終わったら消す** — **種データの利用者を使わない**
#   （**他のケースと登録を奪い合わないため**。#305 の段階 3 で踏んだ所）。
#   **接尾辞を付けるのは、サイトごとに利用者を分けているため**（#260）。
$script:DcrCcClientId          = 'e2e307dcc100000000000000000000aa'
$script:DcrCcClientSecret      = 'e2e_307_5b_dcr_cc_secret_do_not_use_in_production'
$script:DcrCcNoOwnerClientId   = 'e2e307dcc200000000000000000000bb'
$script:DcrCcNoOwnerSecret     = 'e2e_307_5b_dcr_cc_noowner_secret_do_not_use'


# **ID フェデレーションの下流として振る舞うための設定（#250 の段階 5）。**
#   上流は container\E2E\ のコンテナ（https://localhost:44301）で、**test.ps1 の管理外**である
#   （建っていなければ、連携のテストは Skip される）。
#
#   **redirect_uri はクライアント 1 件に 1 つ**なので、**下流ごとに別のクライアント**を使う。
#   登録は container\E2E\docker-compose.yml にある（上流に環境変数で差し込んでいる）。
#
#   **上流の登録は、単数キー（1:1。互換）で渡す。** **雛形の構成ファイルでは、ID 連携の設定は
#   すべてコメントにしてある**（既定では ID 連携を使わない）ので、**ここで全部を与える。**
#   **テストも、この環境変数を読んで上流を探す**（TestEnv.IdFederationEnvKeys。サイトと同じ値を見る）。
#   **複数キー（IdFederationUpstreams）の経路は、下流コンテナで測る**（CN-5.*）。
$script:IdFederationClients = @{
    'core'  = @{
        ClientId = 'e2e1c0de0000000000000000000000c1'
        Secret   = 'E2E_dY3kQ8pR6tW1vZ4xA7bN0mS5jL2hG9fC'
    }
    'netfx' = @{
        ClientId = 'e2e1c0de0000000000000000000000f2'
        Secret   = 'E2E_qP7wE2rT5yU8iO1pA4sD6fG9hJ3kL0zX'
    }
    #   **上流と別のサイトにした下流（127.0.0.1）**（#465）。**戻り先が違うので、別のクライアントにする**
    #   （SAML2 の SP は要求に ACS URL を入れないので、上流は登録の先頭へ返す。同じクライアントに並べられない）。
    'core_xs'  = @{
        ClientId = 'e2e1c0de0000000000000000000000c5'
        Secret   = 'E2E_x5RkT8mW2qN6vB9cY3hJ7pL1sD4fG0aZ'
    }
    'netfx_xs' = @{
        ClientId = 'e2e1c0de0000000000000000000000f6'
        Secret   = 'E2E_f6TnV3bQ9wK1mX7cR5zH2jP8dL4sY0gA'
    }
}

# **テストにも、下流ごとのクライアントを渡す**（#358。RT-358.1 が、管理画面で同じクライアントの上流の行を足すため）。
#   **サイトの OAuth2AndOidcClientID は、後から起動した版の値で上書きされる**ので、下流ごとの名前で置く。
#   **値はテスト専用**（上流の登録は container\E2E\docker-compose.yml）。
foreach ($k in $script:IdFederationClients.Keys)
{
    [Environment]::SetEnvironmentVariable('E2E_IdFederationClientId_' + $k, $script:IdFederationClients[$k].ClientId, 'Process')
    [Environment]::SetEnvironmentVariable('E2E_IdFederationClientSecret_' + $k, $script:IdFederationClients[$k].Secret, 'Process')
}

<#
.SYNOPSIS
    ID フェデレーションの下流として振る舞う設定を、環境変数に置く（#250 の段階 5）。
.PARAMETER TargetKey
    core / netfx
.PARAMETER SiteUrl
    そのサイトが待ち受ける URL（redirect_uri の組み立てに使う）
#>
function Set-IdFederationEnv
{
    param(
        [Parameter(Mandatory)][string] $TargetKey,
        [Parameter(Mandatory)][string] $SiteUrl
    )

    $c = $script:IdFederationClients[$TargetKey]

    $env:OAuth2AndOidcClientID = $c.ClientId
    $env:OAuth2AndOidcSecret = $c.Secret

    # **E2E の下流は root で配信する**（VS の /MultiPurposeAuthSite とは形が違う）
    $env:IdFederationRedirectEndpoint = $SiteUrl.TrimEnd('/') + '/Account/IDFederationRedirectEndPoint'

    # **上流の口**（ブラウザが行く先も、サーバが呼ぶ先も 44301）。
    $env:IdFederationAuthorizeEndpoint = 'https://localhost:44301/authorize'
    $env:IdFederationTokenEndpoint = 'https://localhost:44301/token'
    $env:IdFederationUserInfoEndpoint = 'https://localhost:44301/userinfo'

    # **上流の id_token の検証鍵**（#289 の段階 1）。
    #   **上流は別の鍵を使う**（#293 の段階 1）ので、**上流の .cer を指す。**
    #   **通常は discovery から引く**ので、これは引けなかったときの倒れ先である。
    $env:IdFederationOidcDiscoveryUrl = 'https://localhost:44301/.well-known/openid-configuration'
    $env:IdFederationOidcCerFilePath = $script:X509Dir + '/SHA256RSA_Upstream.cer'

    # **SAML2 の ID 連携**（#286 の段階 2）。
    #   **上流の SSO の口**と、**自分の ACS**（上流の redirect_uri_saml に登録した値）と、
    #   **期待する上流の Issuer**と、**上流の署名証明書**。
    #   **同じ client_id を使う**（上流は Issuer = http://<client_id> で SP を引く）。
    #   **メタデータの URL**（#291）。**口と証明書は、ここから引く。**
    $env:IdFederationSaml2MetadataUrl = 'https://localhost:44301/samlmetadata'
    $env:IdFederationSaml2RequestEndpoint = 'https://localhost:44301/saml2request'
    $env:IdFederationSaml2ResponseEndpoint = $SiteUrl.TrimEnd('/') + '/Account/IDFederationAssertionConsumerService'
    $env:IdFederationSaml2IssuerId = 'https://ssoauth.opentouryo.com'
    $env:IdFederationSaml2CerFilePath = $script:X509Dir + '/SHA256RSA_Upstream.cer'

    # **ID 連携だけでサインインさせるメアドのドメイン**（#639）。
    #   **テスト専用のドメイン**なので、ほかのテストの利用者（@example.com）には効かない。
    #   RT-639.* が、このドメインの利用者で、パスワード・ROPC・パスキーを断り、既定の上流からの ID 連携では入れることを測る。
    $env:IdFederationEmailDomains = 'e2e639.example'

    # **user store の秘密を暗号化する鍵**（#297）。
    #   **既定の通しを「暗号化した状態」で回す**（`RT-297.*` が、その往復を測る）。
    #   **値はテスト用**で、**出力しない**（他の秘密と同じ扱い。`14_TESTING.md` 9 節）。
    $env:UserStoreSecretPassword = 'E2E_SecretBox_8rJ2vQ5mZ1xK'

    # **/jwkcerts のキャッシュ**（#303。E-7）。
    #   **既定の通しを「キャッシュ有効」で回す**（`RT-303.1` が Cache-Control / ETag / 304 を測る）。
    #   **短くしてある**（鍵を入れ替える周期より短いこと。`13_CONFIGURATION.md`）。
    $env:JwkSetCacheMaxAgeSeconds = '300'

    # **クライアントが登録した URL へ、ループバックにも取りに行かせる**（#376）。
    #   **既定は閉じている**（https だけ・内部のアドレスへは行かない）。**E2E の静的配信の足場は http://localhost:44305**（jwks_uri・sector_identifier_uri）。
    $env:OutboundUrlAllowLoopbackHttp = 'true'

    # **認証の失敗を数える**（#305 の段階 2）。
    #   **上限を高くしてある**（`RT-305.3` / `RT-305.4` は、この回数だけ失敗させて断りを測る）。
    #   **低くすると通しが壊れる**（実測）：**負の経路のケースが、共用のクライアントで
    #   意図的にクライアント認証を失敗させる**ので、3 回では**本筋のケースが 401 になった**
    #   （`RT-196.3` / `RT-196.4` / `EX-3.5` ほか 5 件）。
    #   **断る長さは短く**（テストは解除まで待つ）。
    $env:AuthFailureMaxAttempts = '20'
    $env:AuthFailureLockoutSeconds = '5'

    # **数えた分の寿命**（#305 の段階 4）。
    #   **上限まで叩くのに掛かる時間より、長くすること** —
    #   **短いと、数が積まれる前に忘れるので、いつまでも断らない。**
    #   **断る長さ（5 秒）とは別**である。
    $env:AuthFailureWindowSeconds = '60'

    # **利用者のロックアウト**（#305 の段階 4 で `/token` の
    #   `grant_type=password` も、この数えに合流した）。
    #   **上限を高くしてある** — **負の経路のケースが、共用のテスト利用者で
    #   意図的にパスワードを間違える**（`TC-4.2`）ため。
    #   **断る長さは短く**（`RT-305.8` が解除まで待つ）。
    $env:MaxFailedAccessAttemptsBeforeLockout = '20'
    $env:DefaultAccountLockoutTimeSpanFromSeconds = '5'

    # **口ごとのレート制限**（#305 の段階 3）。
    #   **クライアントごとの上限は高くしてある**（`RT-305.5` は、この回数を超えるまで叩く）。
    #   **低くすると通しが壊れる** — **共用のクライアントで多数のケースが同じ口を叩く**ため。
    #   **窓は短く**（テストは次の窓まで待つ）。
    #   **送信元ごとの上限は切ってある（0）** — **通しの全ケースが 127.0.0.1 を共有する**ので、
    #   有効にすると無関係なケースが 429 を受ける。**こちらは `RT-305.6` を単独で回して測る**
    #   （`14_TESTING.md`）。
    $env:RateLimitPerClientPermits = '300'
    $env:RateLimitWindowSeconds = '20'

    # **送信元ごとの上限だけは、呼ぶ側が先に入れていたら尊重する。**
    #   **`RT-305.6` を単独で回して測るため**である（`14_TESTING.md`）。
    #
    #     $env:RateLimitPerIpPermits = '50'
    #     .\2_RunAllTests.ps1 -Launch -Filter RateLimitTests
    #
    #   **通し（何も入れていないとき）は 0 ＝ 制限しない。**
    if (-not $env:RateLimitPerIpPermits)
    {
        $env:RateLimitPerIpPermits = '0'
    }

    # **サインインの画面の送信元ごとの上限**（#569）も、**通しでは切る（0）** — 理由は上と同じ（全ケースが 127.0.0.1 を共有し、
    #   サインインは通しの多くのケースが行う）。**呼ぶ側が先に入れていたら尊重する**（`RT-569.1` を単独で回して測るため）。
    #
    #     $env:RateLimitSignInPerIpPermits = '5'
    #     .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~SignInRateLimitTests"
    if (-not $env:RateLimitSignInPerIpPermits)
    {
        $env:RateLimitSignInPerIpPermits = '0'
    }

    # **2FA を求める利用者**（#569）も、**通しでは求めない（none）** — 求めると、管理者・テスト利用者が 2FA の設定へ送られ、
    #   ほかのケースが回らない。**呼ぶ側が先に入れていたら尊重する**（`RT-569.4`・`.5` を単独で回して測るため）。
    #
    #     $env:RequireTwoFactorFor = 'all'
    #     .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~TwoFactorRequirementTests"
    if (-not $env:RequireTwoFactorFor)
    {
        $env:RequireTwoFactorFor = 'none'
    }

    # **転送ヘッダの取り込みも、呼ぶ側が先に入れていたら尊重する。**
    #   **`RT-305.7`（断りが送信元ごとに分かれる）を単独で回して測るため**である。
    #   **通しの全ケースは 127.0.0.1 を共有する**ので、
    #   **送信元を変えるには `X-Forwarded-For` を取り込ませるしかない。**
    #
    #     $env:UseForwardedHeaders = 'on'
    #     $env:ForwardedHeadersKnownProxies = '127.0.0.1'
    #     .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~RT30507"
    #
    #   **値は `on` である**（`Config.UseForwardedHeaders` は `on` と比べる。
    #   **`true` では効かず、しかも黙って何も起きない** — 実測で踏んだ）。
    #   **`::1` も挙げる**（`localhost` は IPv6 に解決し得る。
    #   **前段として信用しないアドレスからの転送ヘッダは、黙って捨てられる**）。
    #   **通し（何も入れていないとき）は off** ＝ 接続元をそのまま使う。
    if (-not $env:UseForwardedHeaders)
    {
        $env:UseForwardedHeaders = 'off'
    }

    # **退役させる途中の署名証明書**（#292 の段階 3）。
    #   **/samlmetadata が 2 本広告する状態を作る**（`SA-2.2` が、それを測る）。
    #   **値は「いま署名に使っていない証明書」**でよい（広告するだけなので）。
    $env:PreviousSigningCerFilePaths = $script:X509Dir + '/SHA256RSA_Upstream.cer'
}

# ------------------------------------------------------------------
# カバレッジ（#294。-Coverage）
# ------------------------------------------------------------------
# **XPlat Code Coverage（coverlet.collector）では、サイトを測れない。**
#   あれが数えるのは dotnet test の中で読み込まれたコードで、サイトは別のプロセスである。
#   **dotnet-coverage でサイトを包んで起動し、止めるときに書き出させる。**
#   ツールは root\dotnet-tools.json のローカル ツール（dotnet tool restore で揃う）。
$script:CoverageSessions = @()

function Get-ToolRoot
{
    # root（dotnet-tools.json の在り処）。dotnet tool run は、作業フォルダから上へ探す。
    return (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent)
}

function ConvertTo-ArgumentString
{
    param([string[]] $Arguments)

    # **Start-Process は、空白を含む引数を引用符で囲まない**（5.1）。自分で囲む。
    return (($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' ')
}

function Start-CoveredProcess
{
    param(
        [string]   $Session,
        [string]   $Output,
        [string]   $FilePath,
        [string[]] $Arguments,
        [string]   $WorkingDirectory,
        [string]   $OutLog,
        [string]   $ErrLog)

    $collect = @('tool', 'run', 'dotnet-coverage', 'collect',
        '--session-id', $Session,
        '--output', $Output, '--output-format', 'cobertura',
        '--settings', (Join-Path $PSScriptRoot 'coverage.settings.xml'),
        $FilePath) + $Arguments

    $script:CoverageSessions += $Session

    return Start-Process -FilePath 'dotnet' -ArgumentList (ConvertTo-ArgumentString $collect) `
        -WorkingDirectory $WorkingDirectory -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog
}

function Get-DescendantProcessId
{
    param([int] $ParentId)

    $ids = @()
    foreach ($child in @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$ParentId" -ErrorAction SilentlyContinue))
    {
        $ids += [int]$child.ProcessId
        $ids += Get-DescendantProcessId -ParentId ([int]$child.ProcessId)
    }
    return $ids
}

function Stop-CoverageSessions
{
    # **先に計測を閉じて、書き出させる**（サイトを先に止めると、数えた分を失う）。
    Push-Location (Get-ToolRoot)
    try {
        foreach ($s in $script:CoverageSessions)
        {
            Write-Host "カバレッジを書き出します（$s）..." -ForegroundColor Cyan
            & dotnet tool run dotnet-coverage shutdown $s --timeout 180000 2>&1 | ForEach-Object { "  $_" }
        }
    }
    finally {
        Pop-Location
    }
}

function New-CoverageReport
{
    param([string] $CoverageDir)

    $files = @(Get-ChildItem -Path $CoverageDir -Filter '*.cobertura.xml' -ErrorAction SilentlyContinue)

    if ($files.Count -eq 0)
    {
        Write-Warning "カバレッジが書き出されていません（$CoverageDir）。"
        return
    }

    $reportDir = Join-Path $CoverageDir 'report'

    Push-Location (Get-ToolRoot)
    try {
        #  **両版を 1 つのレポートにまとめる**（共通ライブラリは同じファイルなので、行が合わさる）。
        #  **Razor の生成クラスは除く**（画面のテンプレートで、手で書いたコードではない）。
        & dotnet tool run reportgenerator `
            ("-reports:" + (($files | ForEach-Object { $_.FullName }) -join ';')) `
            ("-targetdir:" + $reportDir) `
            '-reporttypes:Html;TextSummary;MarkdownSummaryGithub' `
            '-title:MultiPurposeAuthSite (E2E)' `
            '-classfilters:-AspNetCoreGeneratedDocument.*' 2>&1 | Out-Null
    }
    finally {
        Pop-Location
    }

    $summary = Join-Path $reportDir 'Summary.txt'

    if (Test-Path $summary)
    {
        Write-Host ''
        Write-Host '================ カバレッジ ================' -ForegroundColor Cyan
        Get-Content $summary -Encoding UTF8 | Select-Object -First 14 | ForEach-Object { "  $_" }
        Write-Host ''
        Write-Host ('  レポート : ' + (Join-Path $reportDir 'index.html'))
    }
}

function Wait-Site
{
    param(
        [string] $Name,
        [string] $SiteUrl,
        [System.Diagnostics.Process] $Process,
        [string] $OutLog,
        [string] $ErrLog
    )

    $discovery = "$SiteUrl/.well-known/openid-configuration"
    $ready = $false
    $lastError = ''

    # 待ち時間は「回数 × タイムアウト」ではなく、実時間で測る。
    # 接続が拒否されるうちは即座に返るが、起動中は TimeoutSec まで待つため、
    # 回数で数えると条件によって上限が数倍変わる。
    $deadline = (Get-Date).AddSeconds(90)

    while ((Get-Date) -lt $deadline) {

        # **落ちていたら、待たずに止める。**
        # 起動に失敗しているのに待ち続けても、上限まで無駄に待つだけになる。
        if ($Process.HasExited) {
            throw ("$Name が起動できませんでした（終了コード {0}）。" -f $Process.ExitCode) `
                + "`n  標準出力 : $OutLog" `
                + "`n  標準エラー : $ErrLog"
        }

        try {
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                $res = Invoke-WebRequest -Uri $discovery -TimeoutSec 5 -SkipCertificateCheck
                $code = [int]$res.StatusCode
            }
            else {
                $req = [System.Net.HttpWebRequest]::Create($discovery)
                $req.Timeout = 5000
                $res = $req.GetResponse()
                $code = [int]$res.StatusCode
                $res.Close()
            }

            if ($code -eq 200) { $ready = $true; break }

            $lastError = "HTTP $code"
        }
        catch {
            # 起動中は接続拒否・タイムアウトのどちらもあり得るので、ここでは止めない。
            # **ただし理由は残す。** 握り潰すと、時間切れの原因が分からなくなる。
            $lastError = $_.Exception.Message
        }

        Start-Sleep -Seconds 1
    }

    if (-not $ready) {
        throw "$Name が $SiteUrl で応答しません（90 秒待機）。" `
            + "`n  最後の理由 : $lastError" `
            + "`n  標準出力 : $OutLog" `
            + "`n  標準エラー : $ErrLog"
    }
}

# ------------------------------------------------------------------
# IIS Express の applicationhost.config を作る
# ------------------------------------------------------------------
<#
.SYNOPSIS
    上流と別のサイトにした下流（#465）の log4net の構成を、書き出し先の名前を変えて作る。
.DESCRIPTION
    **同じ構成のまま 2 つ目のプロセスを起動すると、同じログ ファイルを取り合う**（先に開いた方だけが書ける）。
    構成ファイルの FxLog4NetConfFile が指す構成を写し、書き出し先（name="File"）の末尾に接尾辞を付ける。
    **読めなければ $null を返す**（そのときは構成のまま起動する。ログが残らないだけで、テストには関わらない）。
.PARAMETER ConfigFile
    サイトの構成ファイル（appsettings.json / app.config）
.PARAMETER OutPath
    作る構成の置き場所
.PARAMETER Suffix
    書き出し先に付ける接尾辞
#>
function New-CrossSiteLogConf
{
    param(
        [string] $ConfigFile,
        [string] $OutPath,
        [string] $Suffix
    )

    if (-not (Test-Path $ConfigFile)) { return $null }

    $conf = $null
    foreach ($line in [IO.File]::ReadAllLines($ConfigFile)) {
        if ($line -match '^\s*//') { continue }
        if ($line -match '"FxLog4NetConfFile"\s*:\s*"([^"]+)"') { $conf = $Matches[1]; break }
        if ($line -match 'key="FxLog4NetConfFile"\s+value="([^"]+)"') { $conf = $Matches[1]; break }
    }

    if ((-not $conf) -or (-not (Test-Path $conf))) { return $null }

    $text = [IO.File]::ReadAllText($conf)
    $text = [regex]::Replace($text, '(name="File"\s+value=")([^"]*)(")', {
        param($m) $m.Groups[1].Value + $m.Groups[2].Value + $Suffix + $m.Groups[3].Value })

    New-Item -ItemType Directory -Force (Split-Path -Parent $OutPath) | Out-Null
    [IO.File]::WriteAllText($OutPath, $text, (New-Object System.Text.UTF8Encoding($true)))
    return $OutPath
}

# net48 版は ASP.NET なので Kestrel では動かない。
# **既定のテンプレートのサイトを 1 つ書き換えるだけにする。**
# 仮想ディレクトリを作らないので、アプリはサイトの直下（/）に置ける。
function New-IisExpressConfig
{
    param(
        [string] $Path,
        [string] $SitePath,
        [int]    $Port,
        [string] $HostName = 'localhost',
        [switch] $ClientCertificate
    )

    if (-not (Test-Path $iisTmpl)) {
        throw "IIS Express のテンプレートが見つかりません : $iisTmpl"
    }

    [xml]$doc = Get-Content $iisTmpl -Raw

    $site = $doc.configuration.'system.applicationHost'.sites.site |
        Where-Object { $_.name -eq 'WebSite1' } | Select-Object -First 1

    if ($null -eq $site) {
        throw "テンプレートに WebSite1 がありません : $iisTmpl"
    }

    $site.name = 'MPAS48'
    $site.application.virtualDirectory.physicalPath = $SitePath
    $site.bindings.binding.protocol = 'https'
    #   **ホスト名は、ブラウザが開く URL のホスト**（127.0.0.1 でも管理者は要らない。#465）
    $site.bindings.binding.bindingInformation = "*:${Port}:${HostName}"

    # **mTLS のテストのとき（-NetFxMtls）だけ、クライアント証明書を要求させる**（#226）。
    #   SslNegotiateCert は「要求するが、無くても通す」。
    #   **掛けるのは、クライアントを証明書で認証する口と、証明書に紐づくトークンを照合する口だけ**。サイト全体に掛けると、net48 版の FAPI2 の自己テスト
    #   （サーバが自分自身を HTTPS で呼ぶ）が証明書を求められて止まり、RT-197.1 が時間切れになる（実測）。
    #   **掛けていない口には、証明書が渡らない**（tls_client_auth の認証は invalid_client になる。#460）。
    #   **本番の IIS でも同じ口に掛ける**（13_CONFIGURATION.md の mTLS の節。#461）。
    #   管理者権限は要らない（このファイルは test.ps1 が自前で作るもの）。
    if ($ClientCertificate) {
        # /token       : mTLS のクライアント認証
        # /userinfo    : 証明書に紐づくトークン（cnf）の照合
        # /device_authz: mTLS のクライアント認証（RT-346.12。#460）
        # /par・/ciba_authz・/introspect・/revoke: mTLS のクライアント認証（RT-461.1〜.4。#461）
        # ※ 変数名は $path にしない。**引数の $Path（保存先）を上書きする**（大文字小文字を区別しない）
        foreach ($locationPath in 'MPAS48/token', 'MPAS48/userinfo', 'MPAS48/device_authz',
                                  'MPAS48/par', 'MPAS48/ciba_authz', 'MPAS48/introspect', 'MPAS48/revoke') {
            $location = $doc.CreateElement('location')
            $location.SetAttribute('path', $locationPath)
            $location.InnerXml = '<system.webServer><security><access sslFlags="Ssl, SslNegotiateCert" /></security></system.webServer>'
            [void]$doc.configuration.AppendChild($location)
        }
    }

    New-Item -ItemType Directory -Force (Split-Path -Parent $Path) | Out-Null
    $doc.Save($Path)
}

$core  = $null
$netFx = $null
$coreXs  = $null   # 上流と別のサイトの下流（#465）
$netFxXs = $null

# **子プロセス（dotnet）の出力は UTF-8。読む側が UTF-8 でなければ化ける。**
#   例 : 「復元対象のプロジェクト...」が「蠕ｩ蜈・ｯｾ雎｡...」になり、テスト名の日本語も読めなくなる。
#
#   **版ではなく、コンソールのコード ページで決まる。**
#   PowerShell が native コマンドの出力を解釈するのに使うのは [Console]::OutputEncoding で、
#   **これはコンソール（chcp）に従う。7 でも日本語 Windows の既定は 932 である。**
#   （7 が UTF-8 にするのは $OutputEncoding ＝ **送る**側。**受ける**側は別物。）
#
#   **以前は 5.1 のときだけ直していた**（「7 は既定が UTF-8」という誤った前提）。
#   **7 の実コンソールで E2ETests.log が化けて分かった**（#245 の段階 3）。
#   開発機の 5.1 / 7 がどちらも 65001 だったため、それまで表面化しなかった。
#
#   **この実行の間だけ変え、最後に戻す**（コンソールの設定が残らないように）。
$prevConsoleEncoding = $null
try {
    $prevConsoleEncoding = [Console]::OutputEncoding
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
}
catch {
    # コンソールが無い（完全にリダイレクトされた）場合など。読めるかは環境任せになる。
    $prevConsoleEncoding = $null
}

try {

    # **使うストアの DB コンテナを、テストの間だけ起動する**（#305 の後）。
    #   **自分が起動したものだけを、finally で止める。**
    if ($storeService) {
        $storeStarted = Start-StoreContainer -Service $storeService -Port $storePort -Name $info.Name

        #  **自分で起動したときだけ、ログを「その時刻から後」で見る。**
        $since = if ($storeStarted) { $script:StoreSince } else { $null }

        Wait-Store -Service $storeService -Port $storePort -Name $info.Name -Since $since
    }

    if ($Launch) {

        New-Item -ItemType Directory -Force $LogDir | Out-Null

        # **テスト専用のクライアントは、ここでは差し込まない**（#264）。
        #   **サーバ側の種データが、テスト利用者の登録（saml2OAuth2Data）として作る**
        #   （`CommonLibrary/Extensions/Sts/TestClients.cs`。`IsDebug` ＋ `TestUserPWD` のとき）。
        #
        #   **以前は環境変数で差し込んでいた**が、**net48 版は一覧ごと 1 本の環境変数**で渡すため、
        #   **件数に上限があった**（#262 で踏んだ。約 17 件で Windows の環境ブロック 32,767 文字を
        #   超え、**IIS Express が起動するのに全要求が 500 になる**）。
        #   **user store は 1 件ずつ別の行なので、上限が無い。**
        #
        #   **client_id は固定値**で、**E2E の `KnownClients.SeededClientIds` と揃えてある。**
        #   そのため、**テストへ渡す環境変数（`MPAS_<名前>`）も要らない。**

        # **有効期限のテスト（#188）は、寿命をごく短くして測る。**
        #   既定（認可コード 600 秒 / Request Object 300 秒 / refresh_token 14 日）を待つのは現実的でない。
        #   **他のテストは落ちるので、-Filter と併せて使う。**
        if ($ShortLifetimes) {
            Write-Warning '-ShortLifetimes : 寿命をごく短くして起動します。-Filter と併せて使ってください（#188）。'
            $env:OAuth2AuthorizationCodeExpireTimeSpanFromSeconds = '2'
            $env:RequestObjectExpireTimeSpanFromSeconds = '2'
            $env:OAuth2RefreshTokenExpireTimeSpanFromDays = '0'
            $env:DeviceAuthZExpireTimeSpanFromSeconds = '2'   # device_code（#483）
            $env:CibaExpireTimeSpanFromSeconds = '2'          # auth_req_id（#483）
            $env:AuthCookieAbsoluteExpiresFromHours = '0.01'  # サインインのセッションの絶対の上限 36 秒（RT-568.5。#568）
        }

        # **DPoP の nonce のテスト（#311 の段階 4）は、要求する設定で起動して測る。**
        #   **既定は要求しない**（nonce を知らないクライアントが全部止まるため）。
        #   **他の DPoP のテストは落ちるので、-Filter と併せて使う。**
        #   **鍵も渡す** — **渡さないとプロセスごとのランダムになり、
        #   net10.0 版と net48 版で別の nonce になる**（測る分には困らないが、揃えておく）。
        if ($DPoPNonce) {
            Write-Warning '-DPoPNonce : nonce を要求して起動します。-Filter と併せて使ってください（#311）。'
            $env:EnableDPoPNonce = 'true'
            $env:DPoPNonceSecret = 'e2e-dpop-nonce-secret'
            $env:MPAS_DPOP_NONCE = 'true'
        }

        # **Implicit を閉じた配備のテスト（#314）は、閉じた設定で起動して測る。**
        #   **通しは Implicit を開けて起動する**（廃止したフローの回帰を測るため。#220）。
        #   **Implicit / Hybrid（token を含むもの）のテストは落ちるので、-Filter と併せて使う。**
        #   **値は下の 2 か所（net10.0 / net48 の起動）で入れる**（そこで true に上書きしているため）。
        if ($NoImplicit) {
            Write-Warning '-NoImplicit : Implicit を閉じて起動します。-Filter と併せて使ってください（#314）。'
            $env:MPAS_NO_IMPLICIT = 'true'
        }

        # **テスト用の口を閉じた配備のテスト（#431）は、閉じた設定で起動して測る。**
        #   **通しは口を開けて起動する**（自己テスト・受信箱を使うテストがあるため）。
        #   **値は下の 2 か所（net10.0 / net48 の起動）で入れる。**
        if ($LockedDown) {
            Write-Warning '-LockedDown : テスト用の口を閉じて起動します。-Filter と併せて使ってください（#431）。'
            $env:MPAS_LOCKED_DOWN = 'true'
        }

        if ($PSVersionTable.PSVersion.Major -lt 6) {
            # **コールバックは、スクリプト ブロックではなくコンパイルしたデリゲートにする。**
            #   クライアント証明書のネゴシエーション（-NetFxMtls）が入ると、
            #   サーバ証明書の検証が**ランスペースの無いスレッド**で呼ばれ、
            #   スクリプト ブロックでは
            #     「このスレッドには、スクリプトを実行するために使用できる実行空間が存在しません」
            #   になってハンドシェイクごと落ちる（起動待ちが 90 秒で失敗する）。実測で切り分けた（#226）。
            if (-not ('MpasTestTls' -as [type])) {
                Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public static class MpasTestTls
{
    public static void TrustAll()
    {
        ServicePointManager.ServerCertificateValidationCallback =
            delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
            { return true; };
    }
}
"@
            }
            [MpasTestTls]::TrustAll()

            [System.Net.ServicePointManager]::SecurityProtocol =
                [System.Net.SecurityProtocolType]::Tls12
        }

        # --------------------------------------------------------------
        # net10.0 版（Kestrel）
        # --------------------------------------------------------------
        Write-Host "net10.0 版を $Url で起動します..." -ForegroundColor Cyan

        # ビルドは済ませてから起動する（dotnet run のビルドを待たない）。
        dotnet build (Join-Path $programs 'MultiPurposeAuthSiteCore\MultiPurposeAuthSiteCore.sln') `
            -c $Configuration -v:q -nologo | Out-Null

        if ($LASTEXITCODE -ne 0) {
            throw 'net10.0 版のビルドに失敗しました。'
        }

        # **環境変数は、子プロセスの起動時にコピーされる。**
        # 2 つのサイトへ別々の URL を渡せるのは、この性質による。
        # 起動の直前に書き換えること。後から変えても、動いている側には効かない。
        $env:ASPNETCORE_ENVIRONMENT = 'Development'
        $env:OAuth2AuthorizationServerEndpointsRootURI = $Url
        $env:OAuth2ClientEndpointsRootURI = $Url
        # **Obsolete のテスト（Implicit / ROPC）も必ず測る（#220）。**
        #   雛形の既定は無効にしたが、**テストでは有効にして起動する。**
        #   無効なままだと Skip になり、廃止したフローの回帰が効かなくなる。
        $env:EnableImplicitGrantType = $(if ($NoImplicit) { 'false' } else { 'true' })
        # **テスト用の口を閉じるか（#431）。** 付けなければ、手元の設定のまま。
        if ($LockedDown) { $env:IsLockedDownTestEndpoints = 'true' }
        $env:EnableResourceOwnerPasswordCredentialsGrantType = 'true'
        # **動的クライアント登録（RFC 7591）も測る（#307 の段階 1）。**
        #   雛形の既定は無効（口そのものを張らない）だが、**テストでは有効にして起動する。**
        #   無効なままだと registration_endpoint が広告されず、RT-307.* が Skip になる。
        $env:EnableDynamicClientRegistration = 'true'
        # **software_statement の発行者も渡す（#307 の段階 4）。**
        #   **net10.0 は「節」として読む**ので、appSettings__<キー>__<鍵>__<属性> で足す
        #   （UserClaimsMapping と同じ事情）。
        $ssPrefix = 'Env:\appSettings__SoftwareStatementIssuers__' `
            + $script:SoftwareStatementIssuerKey + '__'
        Set-Item -Path ($ssPrefix + 'display_name')  -Value 'E2E Test Vendor'
        Set-Item -Path ($ssPrefix + 'enabled')       -Value 'true'
        Set-Item -Path ($ssPrefix + 'issuer')        -Value $script:SoftwareStatementIssuer
        Set-Item -Path ($ssPrefix + 'cer_file_path') -Value $script:SoftwareStatementCer
        Set-Item -Path ($ssPrefix + 'alg')           -Value $script:SoftwareStatementAlg
        #   **発行者に許す範囲**（#307 の段階 6 の (A)）。
        Set-Item -Path ($ssPrefix + 'allowed_scope') `
            -Value $script:SoftwareStatementAllowedScope
        Set-Item -Path ($ssPrefix + 'allowed_grant_types') `
            -Value $script:SoftwareStatementAllowedGrantTypes

        # **client_credentials から動的登録を叩くクライアントを足す**（#307 の段階 5-b）。
        #   **節として足すので、雛形に在るクライアントは消えない**
        #   （**net48 は 1 本の JSON 文字列なので、この足し方ができない**）。
        $ccPrefix = 'Env:\appSettings__OAuth2ClientsInformation__' `
            + $script:DcrCcClientId + '__'
        Set-Item -Path ($ccPrefix + 'client_secret') -Value $script:DcrCcClientSecret
        Set-Item -Path ($ccPrefix + 'client_name')   -Value 'TestClientDcrCc'
        Set-Item -Path ($ccPrefix + 'scope')         -Value 'client_registration'
        Set-Item -Path ($ccPrefix + 'owner') `
            -Value ('e2e_dcr_owner' + $script:TestUserSuffixCore)

        $ccPrefix2 = 'Env:\appSettings__OAuth2ClientsInformation__' `
            + $script:DcrCcNoOwnerClientId + '__'
        Set-Item -Path ($ccPrefix2 + 'client_secret') -Value $script:DcrCcNoOwnerSecret
        Set-Item -Path ($ccPrefix2 + 'client_name')   -Value 'TestClientDcrCcNoOwner'
        Set-Item -Path ($ccPrefix2 + 'scope')         -Value 'client_registration'
        #   **owner は渡さない**（**それがこのクライアントの役**である）。

        # **テスト利用者をサイトごとに分ける**（#260）。
        #   2 つのサイトを同時に立てるので、DB ストアでは 1 つの DB を共有する。
        #   分けないと、同じ利用者の DeviceToken / UnstructuredData を書き換え合って
        #   間欠で落ちる。**mem では各サイトが自前のストアを持つので、もともと起きない。**
        $env:TestUserSuffix = $script:TestUserSuffixCore

        # ID フェデレーションの下流として振る舞う（#250 の段階 5）
        Set-IdFederationEnv -TargetKey 'core' -SiteUrl $Url

        # **profile / address のクレームの対応付け（#230）。**
        #   この実装は氏名・住所の項目を持たず、入れ物は UnstructuredData（中身は導入する側が決める）。
        #   テストは、画面から入れられる usd1 / usd2 を値の在り処にする。
        #   net10.0 は「節」として読むので、appSettings__<キー>__<クレーム名> で足せる。
        foreach ($m in $script:UserClaimsMapping.GetEnumerator()) {
            Set-Item -Path ("Env:\appSettings__UserClaimsMapping__" + $m.Key) -Value $m.Value
        }

        # UserStore の切り替え（#207）。mem のときは何も渡さない（構成ファイルのまま）。
        if ($UserStoreType -ne 'mem') {
            $env:UserStoreType = $UserStoreType
            Set-Item -Path ("Env:\" + $storeConnKey) -Value $storeConnStr
        }

        # プッシュ通知の送信箱（テスト用）。サイトは FCM に送らず、ここへファイルとして書く（#196）。
        # テストは、認証デバイスの代わりにここを読む。サイトごとに分け、前回の残りは消す。
        $coreOutbox = Join-Path $LogDir 'fcm\core'
        New-Item -ItemType Directory -Force $coreOutbox | Out-Null
        Remove-Item (Join-Path $coreOutbox '*') -Force -ErrorAction SilentlyContinue
        $env:FcmOutboxDirectory = $coreOutbox

        # **メールの送信箱（テスト用。#294）**。サイトは SMTP に送らず、ここへファイルとして書く。
        #   **確認・リセットのリンクや 2FA のコード**を、テストがここから読む。サイトごとに分け、前回の残りは消す。
        $coreMailOutbox = Join-Path $LogDir 'mail\core'
        New-Item -ItemType Directory -Force $coreMailOutbox | Out-Null
        Remove-Item (Join-Path $coreMailOutbox '*') -Force -ErrorAction SilentlyContinue
        $env:MailOutboxDirectory = $coreMailOutbox

        # サイトの出力をファイルへ残す。
        # 起動に失敗したとき、これが無いと「応答しません」しか分からない。
        $coreOut = Join-Path $LogDir 'MpasSite.out.log'
        $coreErr = Join-Path $LogDir 'MpasSite.err.log'

        # **dotnet run ではなく、ビルド済みの exe を直接起動する。**
        # dotnet run はアプリを子プロセスとして起動するため、
        # 親（dotnet）を止めてもアプリが残り、次回の起動がポートを奪われる。
        #   **Linux では拡張子が無い**（apphost。#435）。
        $coreExeName = if ($script:OnLinux) { 'MultiPurposeAuthSite' } else { 'MultiPurposeAuthSite.exe' }
        $coreExe = Get-ChildItem -Recurse -File -ErrorAction SilentlyContinue `
            -Path (Join-Path $coreDir "bin\$Configuration") `
            -Filter $coreExeName | Select-Object -First 1

        if ($null -eq $coreExe) {
            throw "net10.0 版の実行ファイルが見つかりません : $coreDir\bin\$Configuration"
        }

        # **mTLS のテストのために、クライアント証明書を受け付けさせる（#226）。**
        #   アプリのコードは変えず、テスト専用のフック（Tests\MtlsTestHook）を起動時に読ませる。
        #   Kestrel は既定でクライアント証明書を要求せず、要求させても自己署名の証明書はチェーンの検証で落ちるため。
        #   **このサイトにだけ渡す**（環境変数は起動時にコピーされるので、直後に消す）。
        $mtlsHook = $null
        dotnet build (Join-Path $PSScriptRoot 'MtlsTestHook\MtlsTestHook.csproj') `
            -c $Configuration -v:q -nologo | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $mtlsHook = Get-ChildItem -Recurse -ErrorAction SilentlyContinue `
                -Path (Join-Path $PSScriptRoot "MtlsTestHook\bin\$Configuration") `
                -Filter 'MtlsTestHook.dll' | Select-Object -First 1
        }
        if ($null -eq $mtlsHook) {
            Write-Warning 'MtlsTestHook を作れなかったため、mTLS は受け付けません（FA-6 は Skip）。'
        }
        else {
            $env:DOTNET_STARTUP_HOOKS = $mtlsHook.FullName
        }

        # **表示の言語を ja-JP にする（#348）。** 同じフック（MtlsTestHook）が読む。
        #   net10.0 版は要求の言語を見ず、OS の表示言語で画面を出す。**E2E は画面の文言を日本語で見分ける**ので、
        #   英語の OS（GitHub Actions のランナー）でも日本語にそろえる（net48 版は、テストが Accept-Language: ja-JP を送る）。
        #   手元が日本語の OS なら、結果は変わらない。
        $env:MPAS_TEST_UI_CULTURE = 'ja-JP'

        if ($Coverage) {
            # **カバレッジを取る**（#294）。前回の分は消し、ツールを揃えてから包んで起動する。
            $coverageDir = Join-Path $LogDir 'coverage'
            New-Item -ItemType Directory -Force $coverageDir | Out-Null
            Remove-Item (Join-Path $coverageDir '*') -Recurse -Force -ErrorAction SilentlyContinue

            Push-Location (Get-ToolRoot)
            try { & dotnet tool restore 2>&1 | Out-Null } finally { Pop-Location }

            Write-Host '  カバレッジを取ります（dotnet-coverage）。' -ForegroundColor Cyan

            #  **mTLS のフック（DOTNET_STARTUP_HOOKS）は、サイトにだけ渡す。**
            #    **dotnet-coverage 自身も .NET のプロセス**なので、環境変数を引き継ぐと
            #    **別の版の .NET でフックを読もうとして落ちる**（System.Runtime 10.0 が無い）。
            #    **フックを立ててからサイトを起動する .cmd を作り、それを包む。**
            $coreFile = $coreExe.FullName
            $coreArgs = @('--urls', $Url)
            if ($null -ne $mtlsHook) {
                Remove-Item Env:\DOTNET_STARTUP_HOOKS -ErrorAction SilentlyContinue
                $launcher = Join-Path $coverageDir 'launch-core.cmd'
                Set-Content -Path $launcher -Encoding ASCII -Value @(
                    '@echo off',
                    ('set DOTNET_STARTUP_HOOKS=' + $mtlsHook.FullName),
                    ('"' + $coreExe.FullName + '" --urls ' + $Url))
                $coreFile = $env:ComSpec
                $coreArgs = @('/c', $launcher)
            }

            $core = Start-CoveredProcess -Session 'mpas-core' `
                -Output (Join-Path $coverageDir 'core.cobertura.xml') `
                -FilePath $coreFile -Arguments $coreArgs `
                -WorkingDirectory $coreDir -OutLog $coreOut -ErrLog $coreErr
        }
        else {
            #  **-WindowStyle は Linux の pwsh では使えない**（パラメタが無いと例外になる。#435）
            $hidden = @{}
            if (-not $script:OnLinux) { $hidden['WindowStyle'] = 'Hidden' }
            $core = Start-Process -FilePath $coreExe.FullName `
                -ArgumentList @('--urls', $Url) `
                -WorkingDirectory $coreDir -PassThru @hidden `
                -RedirectStandardOutput $coreOut -RedirectStandardError $coreErr
        }

        # --------------------------------------------------------------
        # net10.0 版（上流と別のサイト。#465）
        # --------------------------------------------------------------
        #   **同じ環境で、URL・ID 連携のクライアント・利用者の接尾辞・送信箱・ログだけを替えて、もう 1 つ起動する。**
        #   **測るのは RT-449.1・RT-457.1 の「別のサイト」のケースだけ**なので、カバレッジは取らない。
        Write-Host "net10.0 版（上流と別のサイト）を $CrossSiteUrl で起動します..." -ForegroundColor Cyan

        if ($null -ne $mtlsHook) { $env:DOTNET_STARTUP_HOOKS = $mtlsHook.FullName }
        $env:MPAS_TEST_UI_CULTURE = 'ja-JP'
        $env:OAuth2AuthorizationServerEndpointsRootURI = $CrossSiteUrl
        $env:OAuth2ClientEndpointsRootURI = $CrossSiteUrl
        $env:TestUserSuffix = $script:TestUserSuffixCoreXs
        Set-IdFederationEnv -TargetKey 'core_xs' -SiteUrl $CrossSiteUrl

        $coreXsOutbox = Join-Path $LogDir 'fcm\core_xs'
        New-Item -ItemType Directory -Force $coreXsOutbox | Out-Null
        Remove-Item (Join-Path $coreXsOutbox '*') -Force -ErrorAction SilentlyContinue
        $env:FcmOutboxDirectory = $coreXsOutbox

        $coreXsMailOutbox = Join-Path $LogDir 'mail\core_xs'
        New-Item -ItemType Directory -Force $coreXsMailOutbox | Out-Null
        Remove-Item (Join-Path $coreXsMailOutbox '*') -Force -ErrorAction SilentlyContinue
        $env:MailOutboxDirectory = $coreXsMailOutbox

        $coreXsLogConf = New-CrossSiteLogConf -ConfigFile (Join-Path $coreDir 'appsettings.json') `
            -OutPath (Join-Path $LogDir 'log4net\SampleLogConf.CoreXs.xml') -Suffix '_Xs'
        if ($coreXsLogConf) { $env:FxLog4NetConfFile = $coreXsLogConf }

        $coreXsOut = Join-Path $LogDir 'MpasSiteXs.out.log'
        $coreXsErr = Join-Path $LogDir 'MpasSiteXs.err.log'

        $hiddenXs = @{}
        if (-not $script:OnLinux) { $hiddenXs['WindowStyle'] = 'Hidden' }
        $coreXs = Start-Process -FilePath $coreExe.FullName `
            -ArgumentList @('--urls', $CrossSiteUrl) `
            -WorkingDirectory $coreDir -PassThru @hiddenXs `
            -RedirectStandardOutput $coreXsOut -RedirectStandardError $coreXsErr

        Remove-Item Env:\FxLog4NetConfFile -ErrorAction SilentlyContinue
        Remove-Item Env:\DOTNET_STARTUP_HOOKS -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_TEST_UI_CULTURE -ErrorAction SilentlyContinue

        Wait-Site -Name 'net10.0 版' -SiteUrl $Url -Process $core `
            -OutLog $coreOut -ErrLog $coreErr

        Write-Host '起動しました。' -ForegroundColor Green
        $env:MPAS_CORE_BASEURL = $Url
        $env:MPAS_CORE_FCM_OUTBOX = $coreOutbox
        $env:MPAS_CORE_MAIL_OUTBOX = $coreMailOutbox
        $env:MPAS_CORE_TESTUSER_SUFFIX = $script:TestUserSuffixCore
        if ($null -ne $mtlsHook) { $env:MPAS_CORE_MTLS = 'true' }   # FA-6 を回してよい（#226）

        Wait-Site -Name 'net10.0 版（上流と別のサイト）' -SiteUrl $CrossSiteUrl -Process $coreXs `
            -OutLog $coreXsOut -ErrLog $coreXsErr

        Write-Host '起動しました。' -ForegroundColor Green
        $env:MPAS_CORE_XS_BASEURL = $CrossSiteUrl
        $env:MPAS_CORE_XS_FCM_OUTBOX = $coreXsOutbox
        $env:MPAS_CORE_XS_MAIL_OUTBOX = $coreXsMailOutbox
        $env:MPAS_CORE_XS_TESTUSER_SUFFIX = $script:TestUserSuffixCoreXs

        # --------------------------------------------------------------
        # net48 版（IIS Express）
        # --------------------------------------------------------------
        if ($NoNetFx) {
            Write-Host 'net48 版は起動しません（-NoNetFx）。その分は Skip されます。' -ForegroundColor Yellow
        }
        elseif (-not (Test-Path $iisExe)) {
            Write-Host "IIS Express が見つかりません（$iisExe）。net48 版は Skip されます。" -ForegroundColor Yellow
        }
        elseif (-not (Test-Path (Join-Path $netFxDir 'bin\MultiPurposeAuthSite.dll'))) {
            Write-Host 'net48 版がビルドされていません（..\..\1_BuildAll.ps1）。Skip されます。' -ForegroundColor Yellow
        }
        else {
            Write-Host "net48 版を $NetFxUrl で起動します..." -ForegroundColor Cyan

            $iisCfg   = Join-Path $LogDir 'applicationhost.config'
            $netFxOut = Join-Path $LogDir 'IisExpress.out.log'
            $netFxErr = Join-Path $LogDir 'IisExpress.err.log'

            New-IisExpressConfig -Path $iisCfg -SitePath $netFxDir -Port ([uri]$NetFxUrl).Port `
                -ClientCertificate:$NetFxMtls

            $env:OAuth2AuthorizationServerEndpointsRootURI = $NetFxUrl
            $env:OAuth2ClientEndpointsRootURI = $NetFxUrl
            # **Obsolete のテスト（Implicit / ROPC）も必ず測る（#220）。**
            #   雛形の既定は無効にしたが、**テストでは有効にして起動する。**
            #   無効なままだと Skip になり、廃止したフローの回帰が効かなくなる。
            $env:EnableImplicitGrantType = $(if ($NoImplicit) { 'false' } else { 'true' })
            if ($LockedDown) { $env:IsLockedDownTestEndpoints = 'true' }   # #431
            $env:EnableResourceOwnerPasswordCredentialsGrantType = 'true'
            # **動的クライアント登録（RFC 7591）も測る（#307 の段階 1。上の net10.0 側と同じ理由）**
            $env:EnableDynamicClientRegistration = 'true'
            # **software_statement の発行者も渡す（#307 の段階 4。net48 は 1 本の JSON 文字列）**
            #   **1 行で組む** — **XML の属性値と同じ事情**で、改行を入れる形にしない。
            $env:SoftwareStatementIssuers = (
                '{"' + $script:SoftwareStatementIssuerKey + '":{' +
                '"display_name":"E2E Test Vendor","enabled":"true",' +
                '"issuer":"' + $script:SoftwareStatementIssuer + '",' +
                '"cer_file_path":"' + $script:SoftwareStatementCer + '",' +
                '"alg":"' + $script:SoftwareStatementAlg + '",' +
                '"allowed_scope":"' + $script:SoftwareStatementAllowedScope + '",' +
                '"allowed_grant_types":"' +
                    $script:SoftwareStatementAllowedGrantTypes + '"}}')

            # **テスト利用者をサイトごとに分ける**（#260。上の net10.0 側と同じ理由）
            $env:TestUserSuffix = $script:TestUserSuffixNetFx

            # ID フェデレーションの下流として振る舞う（#250 の段階 5）
            Set-IdFederationEnv -TargetKey 'netfx' -SiteUrl $NetFxUrl

            # クレームの対応付け（#230）。net48 は 1 個の値（JSON 文字列）として読む。
            $env:UserClaimsMapping = '{' + (
                ($script:UserClaimsMapping.GetEnumerator() | ForEach-Object {
                    '"{0}": "{1}"' -f $_.Key, $_.Value }) -join ', ') + '}'

            # UserStore の切り替え（#207）。npg はここに来ない（上で NoNetFx にしている）。
            if ($UserStoreType -ne 'mem') {
                $env:UserStoreType = $UserStoreType
                Set-Item -Path ("Env:\" + $storeConnKey) -Value $storeConnStr
            }

            $netFxOutbox = Join-Path $LogDir 'fcm\netfx'
            New-Item -ItemType Directory -Force $netFxOutbox | Out-Null
            Remove-Item (Join-Path $netFxOutbox '*') -Force -ErrorAction SilentlyContinue
            $env:FcmOutboxDirectory = $netFxOutbox

            $netFxMailOutbox = Join-Path $LogDir 'mail\netfx'
            New-Item -ItemType Directory -Force $netFxMailOutbox | Out-Null
            Remove-Item (Join-Path $netFxMailOutbox '*') -Force -ErrorAction SilentlyContinue
            $env:MailOutboxDirectory = $netFxMailOutbox

            if ($Coverage) {
                # **IIS Express ごと包む**（#294）。**net48 版はプロファイラで測る**（dotnet-coverage が環境変数で渡す）。
                $netFx = Start-CoveredProcess -Session 'mpas-netfx' `
                    -Output (Join-Path $LogDir 'coverage\netfx.cobertura.xml') `
                    -FilePath $iisExe -Arguments @("/config:$iisCfg", '/site:MPAS48') `
                    -WorkingDirectory (Get-ToolRoot) -OutLog $netFxOut -ErrLog $netFxErr
            }
            else {
                $netFx = Start-Process -FilePath $iisExe `
                    -ArgumentList @("/config:$iisCfg", '/site:MPAS48') `
                    -PassThru -WindowStyle Hidden `
                    -RedirectStandardOutput $netFxOut -RedirectStandardError $netFxErr
            }

            Wait-Site -Name 'net48 版' -SiteUrl $NetFxUrl -Process $netFx `
                -OutLog $netFxOut -ErrLog $netFxErr

            Write-Host '起動しました。' -ForegroundColor Green
            $env:MPAS_NETFX_BASEURL = $NetFxUrl
            $env:MPAS_NETFX_FCM_OUTBOX = $netFxOutbox
            $env:MPAS_NETFX_MAIL_OUTBOX = $netFxMailOutbox
            $env:MPAS_NETFX_TESTUSER_SUFFIX = $script:TestUserSuffixNetFx
            if ($NetFxMtls) { $env:MPAS_NETFX_MTLS = 'true' }   # FA-6 を net48 版でも回す（#226）

            # ----------------------------------------------------------
            # net48 版（上流と別のサイト。#465）
            # ----------------------------------------------------------
            #   **net10.0 版と同じく、URL・ID 連携のクライアント・利用者の接尾辞・送信箱・ログだけを替えて、もう 1 つ起動する。**
            #   **IIS Express の構成は別のファイル**にする（サイトは 1 つずつ。mTLS の口は要らない）。
            Write-Host "net48 版（上流と別のサイト）を $NetFxCrossSiteUrl で起動します..." -ForegroundColor Cyan

            $iisXsCfg   = Join-Path $LogDir 'applicationhost.xs.config'
            $netFxXsOut = Join-Path $LogDir 'IisExpressXs.out.log'
            $netFxXsErr = Join-Path $LogDir 'IisExpressXs.err.log'

            New-IisExpressConfig -Path $iisXsCfg -SitePath $netFxDir -Port ([uri]$NetFxCrossSiteUrl).Port `
                -HostName ([uri]$NetFxCrossSiteUrl).Host

            $env:OAuth2AuthorizationServerEndpointsRootURI = $NetFxCrossSiteUrl
            $env:OAuth2ClientEndpointsRootURI = $NetFxCrossSiteUrl
            $env:TestUserSuffix = $script:TestUserSuffixNetFxXs
            Set-IdFederationEnv -TargetKey 'netfx_xs' -SiteUrl $NetFxCrossSiteUrl

            $netFxXsOutbox = Join-Path $LogDir 'fcm\netfx_xs'
            New-Item -ItemType Directory -Force $netFxXsOutbox | Out-Null
            Remove-Item (Join-Path $netFxXsOutbox '*') -Force -ErrorAction SilentlyContinue
            $env:FcmOutboxDirectory = $netFxXsOutbox

            $netFxXsMailOutbox = Join-Path $LogDir 'mail\netfx_xs'
            New-Item -ItemType Directory -Force $netFxXsMailOutbox | Out-Null
            Remove-Item (Join-Path $netFxXsMailOutbox '*') -Force -ErrorAction SilentlyContinue
            $env:MailOutboxDirectory = $netFxXsMailOutbox

            $netFxXsLogConf = New-CrossSiteLogConf -ConfigFile (Join-Path $netFxDir 'app.config') `
                -OutPath (Join-Path $LogDir 'log4net\SampleLogConf.NetFxXs.xml') -Suffix '_Xs'
            if ($netFxXsLogConf) { $env:FxLog4NetConfFile = $netFxXsLogConf }

            $netFxXs = Start-Process -FilePath $iisExe `
                -ArgumentList @("/config:$iisXsCfg", '/site:MPAS48') `
                -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput $netFxXsOut -RedirectStandardError $netFxXsErr

            Remove-Item Env:\FxLog4NetConfFile -ErrorAction SilentlyContinue

            Wait-Site -Name 'net48 版（上流と別のサイト）' -SiteUrl $NetFxCrossSiteUrl -Process $netFxXs `
                -OutLog $netFxXsOut -ErrLog $netFxXsErr

            Write-Host '起動しました。' -ForegroundColor Green
            $env:MPAS_NETFX_XS_BASEURL = $NetFxCrossSiteUrl
            $env:MPAS_NETFX_XS_FCM_OUTBOX = $netFxXsOutbox
            $env:MPAS_NETFX_XS_MAIL_OUTBOX = $netFxXsMailOutbox
            $env:MPAS_NETFX_XS_TESTUSER_SUFFIX = $script:TestUserSuffixNetFxXs
        }

        # **RT-307.18 〜 .21 を回してよい**（#307 の段階 4）。
        #   **期待する iss をテストへ渡す** — **サイトへ渡した値と、必ず同じ値を使う。**
        #   **渡していなければ、テスト側は Skip する**（MtlsTests.SkipIfNoMtls と同じ作法）。
        $env:MPAS_SOFTWARE_STATEMENT_ISS = $script:SoftwareStatementIssuer

        # **RT-307.25 / .26 を回してよい**（#307 の段階 6）。
        #   **サイトへ渡した値と、必ず同じ値をテストへ渡す。**
        #   **両方の対象に同じ発行者を渡している**ので、**しるしは対象ごとに分けない**
        #   （**構成ファイル発のクライアント（段階 5-b）とは事情が違う**）。
        $env:MPAS_SOFTWARE_STATEMENT_ALLOWED_SCOPE = $script:SoftwareStatementAllowedScope
        $env:MPAS_SOFTWARE_STATEMENT_ROLLOVER      = 'true'   # 2 本目の鍵も渡してある

        # **RT-308.* を回してよい**（#308 の段階 3）。
        #   **設定の発行者の「鍵」をテストへ渡す** —
        #   **「設定に在る鍵は、画面から足せない」ことを測る**のに要る。
        $env:MPAS_SOFTWARE_STATEMENT_KEY = $script:SoftwareStatementIssuerKey

        # **RT-307.22 〜 .24 を回してよい**（#307 の段階 5-b）。
        #   **サイトへ渡した値と、必ず同じ値をテストへ渡す。**
        #   **渡していなければ Skip する**（net48 はここに来ないので、そちらは Skip）。
        #   **対象ごとのしるしにする**（`MPAS_CORE_MTLS` と同じ作法）。
        #   **process 全体に置くと、net48 のケースも「渡された」と見なして落ちる**（実測）。
        $env:MPAS_CORE_DCR_CC_CLIENT_ID             = $script:DcrCcClientId
        $env:MPAS_CORE_DCR_CC_CLIENT_SECRET         = $script:DcrCcClientSecret
        $env:MPAS_CORE_DCR_CC_OWNER                 = ('e2e_dcr_owner' + $script:TestUserSuffixCore)
        $env:MPAS_CORE_DCR_CC_NOOWNER_CLIENT_ID     = $script:DcrCcNoOwnerClientId
        $env:MPAS_CORE_DCR_CC_NOOWNER_CLIENT_SECRET = $script:DcrCcNoOwnerSecret

        if ($ShortLifetimes) {
            Remove-Item Env:\OAuth2AuthorizationCodeExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
            Remove-Item Env:\RequestObjectExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
            Remove-Item Env:\OAuth2RefreshTokenExpireTimeSpanFromDays -ErrorAction SilentlyContinue
            Remove-Item Env:\DeviceAuthZExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
            Remove-Item Env:\CibaExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
            Remove-Item Env:\AuthCookieAbsoluteExpiresFromHours -ErrorAction SilentlyContinue
            $env:MPAS_SHORT_LIFETIMES = 'true'   # RT-188 を回してよい（#188）
        }

        # 役目は終わっている。テスト側へ持ち込まない。
        Remove-Item Env:\OAuth2AuthorizationServerEndpointsRootURI -ErrorAction SilentlyContinue
        Remove-Item Env:\OAuth2ClientEndpointsRootURI -ErrorAction SilentlyContinue
        Remove-Item Env:\FcmOutboxDirectory -ErrorAction SilentlyContinue
        Remove-Item Env:\MailOutboxDirectory -ErrorAction SilentlyContinue

        # **接続文字列を、テスト プロセスへ引き継がない。**
        # テストはサイトを HTTP で叩くだけで、DB へは触らない。
        if ($UserStoreType -ne 'mem') {
            Remove-Item Env:\UserStoreType -ErrorAction SilentlyContinue
            Remove-Item -Path ("Env:\" + $storeConnKey) -ErrorAction SilentlyContinue
        }
    }

    $testArgs = @('test', $csproj, '-c', $Configuration, '--logger', 'console;verbosity=normal')

    # **有効期限のテスト（RT-188）は、既定では走らせない**（#188）。
    #   ごく短い寿命で起動したときにだけ意味があり、既定の寿命では測れない。
    #   xUnit は「ケースが 0 件の Theory」を失敗として数えるため、
    #   **ケースを作らないのではなく、ここで除外する。**
    $expr = $Filter

    if (-not $ShortLifetimes) {
        $exclude = 'FullyQualifiedName!~LifetimeTests'
        if ($expr) { $expr = "($expr)&$exclude" } else { $expr = $exclude }
    }

    # **DPoP の nonce のテスト（RT-311.13 / RT-311.14）も、既定では走らせない**
    #   （#311 の段階 4）。**nonce を要求する設定で起動したときにだけ意味がある。**
    #   **ケースを作らないのではなく、ここで除外する**（上の RT-188 と同じ事情）。
    #   **チャレンジのスキーム（RT-311.12）は DPoPChallengeTests に在り、いつでも走る。**
    if (-not $DPoPNonce) {
        $exclude = 'FullyQualifiedName!~DPoPNonceTests'
        if ($expr) { $expr = "($expr)&$exclude" } else { $expr = $exclude }
    }

    # **Implicit を閉じた配備のテスト（RT-314）も、既定では走らせない**（#314）。
    #   **閉じた設定で起動したときにだけ意味がある**（上の DPoPNonceTests と同じ事情）。
    if (-not $NoImplicit) {
        $exclude = 'FullyQualifiedName!~ImplicitDisabledTests'
        if ($expr) { $expr = "($expr)&$exclude" } else { $expr = $exclude }
    }

    # **テスト用の口を閉じた配備のテスト（RT-431）も、既定では走らせない**（#431。上と同じ事情）。
    if (-not $LockedDown) {
        $exclude = 'FullyQualifiedName!~LockedDownTests'
        if ($expr) { $expr = "($expr)&$exclude" } else { $expr = $exclude }
    }

    # **ブラウザで測るもの（UI）を外す**（#277 の段階 7）。
    #   **既定では走らせる。** **ブラウザが無ければ Skip する**ので、
    #   **netfx 版やコンテナと同じ流儀**で、測れないことが結果に出る。
    #   **外す口だけ用意しておく**（ブラウザを動かしたくない場合）。
    if ($NoWebUI) {
        $exclude = 'FullyQualifiedName!~Tests.WebUI'
        if ($expr) { $expr = "($expr)&$exclude" } else { $expr = $exclude }
    }

    if ($expr) {
        $testArgs += @('--filter', $expr)
    }

    if ($TrxPath) {
        # --logger trx は --results-directory の下に書く。
        # 呼び出し側が指定したパスにそのまま置きたいので、分解して渡す。
        $trxDir  = Split-Path -Parent $TrxPath
        $trxName = Split-Path -Leaf $TrxPath

        if ($trxDir) {
            New-Item -ItemType Directory -Force $trxDir | Out-Null
            $testArgs += @('--results-directory', $trxDir)
        }

        $testArgs += @('--logger', "trx;LogFileName=$trxName")
    }

    # **ここだけ $ErrorActionPreference を Continue にし、標準エラーを文字列にして流す。**
    # Windows PowerShell 5.1 は、出力をリダイレクトしているとき、ネイティブ コマンドの
    # 標準エラー出力を 1 行ずつ ErrorRecord（NativeCommandError）に包む。
    # xUnit は失敗したテストの [FAIL] 行を標準エラーに書くため、Stop のままだと
    # **最初の失敗でスクリプトが止まり、集計も報告書も作られない**（実際に止まった）。
    # 全件成功している間は標準エラーに何も出ないので、表面化しない。
    # 合否は $LASTEXITCODE と TRX で判定するので、ここで止める必要は無い。
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & dotnet @testArgs 2>&1 | ForEach-Object { "$_" }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $eap
    }
}
finally {
    # **カバレッジを取っているときは、サイトは dotnet-coverage の子プロセス**である（#294）。
    #   **子の番号を先に控え、計測を閉じて書き出させてから、子まで止める**
    #   （親だけ止めると、サイトが残って次回の起動がポートを奪われる）。
    $children = @()
    if ($Coverage) {
        foreach ($p in @($core, $netFx)) {
            if ($null -ne $p) { $children += Get-DescendantProcessId -ParentId $p.Id }
        }
        Stop-CoverageSessions
    }

    foreach ($p in @($core, $netFx, $coreXs, $netFxXs)) {
        if ($null -ne $p -and -not $p.HasExited) {
            Write-Host 'サイトを停止します...' -ForegroundColor Cyan
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($id in $children) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
    }

    if ($Coverage -and $LogDir) {
        New-CoverageReport -CoverageDir (Join-Path $LogDir 'coverage')
    }

    # **自分が起動した DB コンテナだけを止める**（#305 の後）。
    #   **既に起動していたものは、そのまま残す。**
    if ($storeStarted -and $storeService) {
        Stop-StoreContainer -Service $storeService -Name $storeService
    }

    if ($Launch) {
        Remove-Item Env:\OAuth2AuthorizationServerEndpointsRootURI -ErrorAction SilentlyContinue
        Remove-Item Env:\OAuth2ClientEndpointsRootURI -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_BASEURL -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_NETFX_BASEURL -ErrorAction SilentlyContinue
        Remove-Item Env:\FcmOutboxDirectory -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_FCM_OUTBOX -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_NETFX_FCM_OUTBOX -ErrorAction SilentlyContinue
        Remove-Item Env:\MailOutboxDirectory -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_MAIL_OUTBOX -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_NETFX_MAIL_OUTBOX -ErrorAction SilentlyContinue
        Remove-Item Env:\TestUserSuffix -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_TESTUSER_SUFFIX -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_NETFX_TESTUSER_SUFFIX -ErrorAction SilentlyContinue
        foreach ($n in 'BASEURL', 'FCM_OUTBOX', 'MAIL_OUTBOX', 'TESTUSER_SUFFIX') {
            Remove-Item ('Env:\MPAS_CORE_XS_' + $n) -ErrorAction SilentlyContinue
            Remove-Item ('Env:\MPAS_NETFX_XS_' + $n) -ErrorAction SilentlyContinue
        }
        Remove-Item Env:\MPAS_TESTCLIENT4_2 -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_TESTCLIENT4_3 -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_TESTCLIENT2_2 -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_TESTCLIENT2_3 -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_MTLS -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_NETFX_MTLS -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_SHORT_LIFETIMES -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_SOFTWARE_STATEMENT_ALLOWED_SCOPE -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_SOFTWARE_STATEMENT_ROLLOVER -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_SOFTWARE_STATEMENT_KEY -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_DCR_CC_CLIENT_ID -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_DCR_CC_CLIENT_SECRET -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_DCR_CC_OWNER -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_DCR_CC_NOOWNER_CLIENT_ID -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_CORE_DCR_CC_NOOWNER_CLIENT_SECRET -ErrorAction SilentlyContinue
        Remove-Item Env:\OAuth2AuthorizationCodeExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
        Remove-Item Env:\RequestObjectExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
        Remove-Item Env:\OAuth2RefreshTokenExpireTimeSpanFromDays -ErrorAction SilentlyContinue
        Remove-Item Env:\DeviceAuthZExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
        Remove-Item Env:\CibaExpireTimeSpanFromSeconds -ErrorAction SilentlyContinue
        Remove-Item Env:\AuthCookieAbsoluteExpiresFromHours -ErrorAction SilentlyContinue
        Remove-Item Env:\DOTNET_STARTUP_HOOKS -ErrorAction SilentlyContinue
        Remove-Item Env:\MPAS_TEST_UI_CULTURE -ErrorAction SilentlyContinue
    }

    # コンソールの文字コードを戻す（この実行の間だけ UTF-8 にしている）
    if ($null -ne $prevConsoleEncoding) {
        try { [Console]::OutputEncoding = $prevConsoleEncoding } catch { }
    }
}

exit $exitCode
