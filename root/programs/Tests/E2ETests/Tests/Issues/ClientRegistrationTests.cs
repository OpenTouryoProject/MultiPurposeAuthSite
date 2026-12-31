//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：ClientRegistrationTests
//* クラス日本語名  ：RT-307 動的クライアント登録（RFC 7591 / 7592）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/18  玄人 幸道         新規（#307 の段階 1）
//*  2026/10/21  玄人 幸道         RT-307.4 の jwks_uri を「読めない URL は 400」にした（#309 の段階 1）
//*  2026/10/24  玄人 幸道         独自 scope の userid を廃止した（pairwise の sub を打ち消すため。#294）
//*  2026/10/26  玄人 幸道         RT-307.27（動的登録の CRUD の後で、保存された行を確かめる）を追加（#294）
//*  2026/10/26  玄人 幸道         RT-307.28（管理画面で保存しても、画面に出ない列が残る）を追加（#294）
//*  2026/10/26  玄人 幸道         RT-307.29（登録を消すと、全利用者の同意が消える）を追加（#294）
//*  2026/10/29  玄人 幸道         RT-307.5 で expires_in も絞った期限であることを見る（#294）
//*  2026/10/30  玄人 幸道         RT-307.16 の (6)（device_code × private_key_jwt を断る）を外した（受けるようにした。#294）
//*  2026/11/08  玄人 幸道         RT-346.1（プロファイルを強制する 4 つのメタデータを、動的登録で立てて読み戻す）を追加（#346 の段階 1）
//*  2026/11/17  玄人 幸道         client_assertion の aud を issuer にした（クライアント認証は issuer だけを受ける。RFC 10070 §4。#398）
//*  2026/11/24  玄人 幸道         RT-430.3（動的登録の client_name は応答で返り、同意の画面に出る）・.4（GET・PUT・断る値）を足し、RT-307.1 の補足を直した（#430）
//*  2026/11/25  玄人 幸道         RT-426.2（動的登録でログアウトの URL を登録でき、効き、PUT で省けば消える）・.3（断る値）を足した（#426）
//*  2026/11/25  玄人 幸道         RT-426.3 に、post_logout_redirect_uris のスキーム、ログアウトの URL のフラグメント、frontchannel_logout_uri の同一オリジンを足した（#426）
//*  2026/11/26  玄人 幸道         RT-433（form_post の応答は http/https の redirect_uri のときだけ出す。javascript: は <form action> に出さない）を足した（#433）
//*  2026/11/27  玄人 幸道         RT-437.1（//host・C:/x・file:/// の redirect_uri は OS によらず 400。カスタム スキームは通す）を足した（#437）
//*  2026/11/27  玄人 幸道         RT-437.1 に (5)（符号化していない非 ASCII は両版とも 400、符号化した形は 201）を足した（#437）
//*  2026/12/03  玄人 幸道         RT-459.1（redirect_uris 以外の URI の項目は、http・https の絶対 URI だけ。符号化していない非 ASCII は両版とも 400）を足した（#459）
//*  2026/11/30  玄人 幸道         Back-Channel Logout の受信箱を使うので、BackChannelLogoutTests と同じコレクションに入れた（#447）
//*  2026/12/04  玄人 幸道         RT-307.15 の net48 版は、登録する DN を KnownClients.MtlsSubjectDn に固定した（-NetFxMtls で証明書が見つからなかった。#460）
//*  2026/12/06  玄人 幸道         RT-477.1・.2（2048 ビットより短い RSA の鍵の client_assertion・Request Object を受けない）を足した（#477）
//*  2026/12/11  玄人 幸道         RT-488.7（動的登録の口は、読めない本文・長い本文・長いパスで落ちない）を足した（#488）
//*  2026/12/11  玄人 幸道         RT-488.22（software_statement の中の型の違う値で落ちない）を足した（#488）
//*  2026/12/11  玄人 幸道         RT-526.1（software_statement の aud が文字列でなければ断る）を足し、RT-488.22 に aud がオブジェクトの値を戻した（#526）
//*  2026/12/13  玄人 幸道         RT-487.4（authorization_signed_response_alg に none を登録させない）を足した（#487）
//*  2026/12/15  玄人 幸道         サインアウトするテストを、使い捨ての利用者（ThrowawayUser）で回すようにした（サインアウトが SecurityStamp を変えるため。#559）
//*  2026/12/15  玄人 幸道         RT-552.1（1 つの RSA の鍵は 1 つの alg でだけ client_assertion を受ける）を追加し、RT-477.1 の対照を RS256 にした（RFC 8725 §3.1。#552）
//*  2026/12/16  玄人 幸道         RT-552.2（JWT Bearer のグラントの assertion も、RSA の鍵の 1 つの alg でだけ受ける）を追加（RFC 8725 §3.1。#552）
//*  2026/12/17  玄人 幸道         RT-433 は、自動で送る form を onload の文字列ではなく、印（data-mpas-autosubmit）で見分ける（自動で送るのを外のファイルに移した。#576）
//*  2026/12/20  玄人 幸道         アクセス トークンの範囲を、独自の scopes ではなく scope から読むようにした（#589）
//*  2026/12/30  玄人 幸道         RT-627.1〜.3（登録の scope を狭めた後の更新・照会は、今の登録の scope で絞る）を足した（#627）
//*  2026/12/30  玄人 幸道         RT-632.4（更新の要求の scope と、今の登録の scope の両方で絞る）を足した（#632）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Fapi;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-307. **動的クライアント登録**（RFC 7591 / 7592。#307 の段階 1 と段階 2）。
    /// </summary>
    /// <remarks>
    /// **以前はクライアント登録に WebUI しか無かった**（`ANALYSIS-IdP.md` の D-4）。
    /// **API が無いので、CI や IaC からクライアントを作れなかった。**
    ///
    /// **段階 1 の形** : **ROPC で専用 scope（`client_registration`）の
    /// アクセス トークンを取り**、**それを Bearer に付けて `registration_endpoint` へ `POST` する。**
    /// **所有者は、そのトークンの `sub` の利用者**である。
    ///
    /// **段階 5-a で、1 利用者 n クライアントになった。**
    /// **所有者の置き場所を `Users.ClientID`（1 枠・NOT NULL・一意）から
    /// `Saml2OAuth2Data.OwnerUserId`（行ごと）へ移した**ためである。
    /// **上限は設けていない**（**洪水はレート制限で受ける**。#305 の段階 3）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | **`RT-307.1`** | **登録でき、返った資格情報で実際に認可コードが取れる** |
    /// | **`RT-307.2`** | **トークンが無ければ 401／scope が足りなければ 403** |
    /// | **`RT-307.3`** | **2 件目以降も登録できる**（**1 利用者 n クライアント**。#307 の段階 5-a） |
    /// | **`RT-307.4`** | **メタデータの誤りは `400`**（`jwks_uri` / `redirect_uris` 無し / 対応しない組み合わせ） |
    /// | **`RT-437.1`** | **`//host`・`C:/x`・`file:///`・符号化していない非 ASCII の `redirect_uri` も `400`**（OS・版によらない。#437） |
    /// | **`RT-459.1`** | **`redirect_uris` 以外の URI の項目（9 つ）は、http・https の絶対 URI だけ**。符号化していない非 ASCII・`javascript:`・`data:`・`file:` は `400`（版によらない。#459） |
    /// | **`RT-307.5`** | **専用トークンは scope も有効期限も絞られている**（**応答の `expires_in` も**。#294） |
    /// | **`RT-307.6`** | **登録した `response_types` が効く** |
    /// | **`RT-307.7`** | **登録した `grant_types` が効く** |
    /// | **`RT-307.8`** | **登録した `scope` が効く**（DB に登録したクライアントでも） |
    /// | **`RT-627.1`** | **登録の `scope` を狭めた後の更新は、外した `scope` を出さない**（新しい refresh_token は元の範囲。#627） |
    /// | **`RT-627.2`** | **登録の `scope` が預けた範囲と重ならなくなった後の更新は `invalid_grant`**（その refresh_token はもう使えない。#627） |
    /// | **`RT-627.3`** | **refresh_token の照会も、今の登録の `scope` で絞る**（重ならなければ `active=false`。#627） |
    /// | **`RT-307.9`** | **`GET` で登録を読める**（`client_secret` は返さない） |
    /// | **`RT-307.10`** | **`PUT` で全置換でき、置換が実際に効く** |
    /// | **`RT-307.11`** | **`DELETE` で消え、既に出ているトークンも通らなくなり、登録し直せる** |
    /// | **`RT-307.12`** | **管理 API は `registration_access_token` 以外では叩けない** |
    /// | **`RT-307.13`** | **`PUT` の誤りは `400`**（**登録は変わらない**） |
    /// | **`RT-307.14`** | **`private_key_jwt` で登録でき、その鍵で認証できる**（**秘密では通らない**） |
    /// | **`RT-307.15`** | **`tls_client_auth` で登録でき、その証明書で認証できる**（**既定は core だけ**） |
    /// | **`RT-307.16`** | **方法と鍵の誤りは、登録の時点で `400`** |
    /// | **`RT-307.17`** | **`PUT` で方法を省くと秘密に戻るが、鍵は消えない** |
    /// | **`RT-307.18`** | **`software_statement` で登録でき、主張が本文（plain JSON）に勝つ** |
    /// | **`RT-307.19`** | **壊れた statement は `400` ＋ `invalid_software_statement`** |
    /// | **`RT-307.20`** | **知らない発行者は `400` ＋ `unapproved_software_statement`** |
    /// | **`RT-307.21`** | **`PUT` でも statement が効き、省くと本文が通る** |
    /// | **`RT-346.1`** | **プロファイルを強制する 4 つのメタデータを立てられ、読み戻せる**（**DB の列を通る**。#346 の段階 1。動的登録の部品を使うので、ここに置く） |
    ///
    /// **段階 2 は RFC 7592**（`registration_client_uri` ＝ `…/register/{client_id}`）。
    /// **管理のトークンは、登録の応答で 1 回だけ返る**（**こちらはハッシュしか持たない**）。
    ///
    /// **使い捨ての利用者を 2 人使う。**
    /// **段階 5-a で n 件になったので、分ける必要はもう無い**が、
    /// **分けたままにしてある** — **「管理 API を叩く権限」と「登録の所有者」は別物**であり、
    /// **その形で測り続ける方が、本来の使い方に近い。**
    ///
    /// **段階 3 は、クライアント認証の方法**（`token_endpoint_auth_method`）。
    /// **検証する側は実装済み**（`private_key_jwt` は #239 / #129 の段階 2、
    /// `tls_client_auth` は #226）で、**動的登録だけが断っていた。**
    /// **登録された方法は認証でも効く** — **明示が無ければ秘密ベースの 2 つだけ**で、
    /// **鍵や DN を登録しただけでは、その方法では通らない。**
    ///
    /// **段階 4 は `software_statement`**（RFC 7591 §2.3）。
    /// **信頼する発行者が署名した JWT を受け、主張を本文へ重ねる**（**statement が勝つ**）。
    ///
    /// | | |
    /// |---|---|
    /// | **鍵は「発行者ごと」** | **クライアントごとではない**（クライアント自身の鍵は段階 3 の `jwks`） |
    /// | 設定 | **`SoftwareStatementIssuers`**（`iss` / `.cer` / `alg`）。**1 件も無ければ受け付けない** |
    /// | **認可は別** | **statement は 2 つの専用トークンを置き換えない**（**同梱されて配布される ＝ 秘密ではない**） |
    /// | 保管 | **しない。** 応答にも返さない（§3.2.1 で任意）。**＝ 列は増えていない** |
    ///
    /// **E2E は、`SpRp_RsaPfxFilePath` で statement に署名する。**
    /// **サイトには、その対の `.cer` を「発行者の検証鍵」として渡す**（`test.ps1` が渡す）。
    /// **渡っていない配備では、`RT-307.18` 〜 `.21` は Skip する。**
    ///
    /// **Discovery に `registration_endpoint` が載ることは `RT-189.*`（`DiscoveryTests`）ではなく、
    /// ここで測る** — **広告は `EnableDynamicClientRegistration` で出入りする**ので、
    /// **既定の配備の Discovery には載らない。**
    ///
    /// **`RT-426` は Back-Channel Logout の受信箱を使う**ので、`BackChannelLogoutTests` と同じコレクションに入れて直列にする（#447）。
    /// </remarks>
    [Collection(BackChannelLogoutTests.LogoutBoxCollection)]
    public class ClientRegistrationTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ClientRegistrationTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>登録する折り返し先</summary>
        private const string UriA = "https://localhost:44300/e2e/rt307/a";

        /// <summary>登録する折り返し先（2 本目）</summary>
        private const string UriB = "https://localhost:44300/e2e/rt307/b";

        #region RT-307.1

        /// <summary>RT-307.1 登録でき、返った資格情報で認可コードが取れる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30701_登録でき返った資格情報で認可コードが取れる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.1",
                    "`registration_endpoint` で登録でき、返った `client_id` / `client_secret` で"
                    + "実際に認可コードが取れる",
                    "**登録が「本当に効いている」ことまで測る。**"
                    + "**201 と `client_id` が返るだけでは、使える登録になったとは言えない** — "
                    + "**`redirect_uri` が正しい列に入っていなければ、認可要求が通らない。**",
                    "RFC 7591 §3.1 / §3.2.1（201 Created）/ OIDC DCR 1.0 §2 / #307");

                r.Target("POST " + "registration_endpoint" + "（専用 scope の AT を Bearer に付ける）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) redirect_uris を 2 本登録する");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriA, UriB));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)res.StatusCode).ToString());

                    string clientId = res.String("client_id");
                    string clientSecret = res.String("client_secret");

                    r.Verify("client_id が返る", !string.IsNullOrEmpty(clientId),
                        "返る", string.IsNullOrEmpty(clientId) ? "**返らない**" : "返った");

                    r.Verify("client_secret が返る", !string.IsNullOrEmpty(clientSecret),
                        "返る", string.IsNullOrEmpty(clientSecret) ? "**返らない**" : "返った（値は出さない）");

                    r.Verify("client_id_issued_at が返る",
                        res.IsJson && res.Json.TryGetProperty(
                            "client_id_issued_at", out JsonElement _),
                        "返る", res.IsJson ? "—" : "**JSON ではない**");

                    r.VerifyEqual("client_secret_expires_at は 0（期限なし）", "0",
                        (res.IsJson && res.Json.TryGetProperty(
                            "client_secret_expires_at", out JsonElement exp))
                            ? exp.ToString() : "（無い）");

                    r.VerifyEqual("grant_types の既定は authorization_code", "True",
                        res.ArrayContains("grant_types", "authorization_code").ToString());

                    r.VerifyEqual("response_types の既定は code", "True",
                        res.ArrayContains("response_types", "code").ToString());

                    r.VerifyEqual("redirect_uris に 1 本目が入る", "True",
                        res.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("redirect_uris に 2 本目が入る", "True",
                        res.ArrayContains("redirect_uris", UriB).ToString());

                    r.Step("(2) 返った資格情報で、認可コードを取る");

                    ClientRegistration registered = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        RedirectUri = UriA
                    };

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, registered, "openid email", "state-307", "nonce-307", UriA);

                    r.Verify("code が返る", !string.IsNullOrEmpty(authz.Code),
                        "返る", string.IsNullOrEmpty(authz.Code)
                            ? "**返らない（error=" + (authz.Error ?? "なし") + "）**" : "返った");

                    r.Note("**`client_name` は、画面に出す名前の列（`ClientDisplayName`）に入り、応答で返る**（#430。`RT-430.3`）。"
                        + "**`ClientName` の列（識別の名前）は利用者名のまま**で、"
                        + "`Helper.GetClientName` が「登録が在るか」の判定に使っている。**応答にも入れない**（利用者名を漏らさないため）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-430.3

        /// <summary>RT-430.3 動的登録の client_name は、応答で返り、同意の画面に出る（登録者の利用者名は出ない）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT43003_動的登録のclient_nameは応答で返り同意の画面に出る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-430.3",
                    "**動的登録で送った `client_name` は、応答の `client_name` で返り、同意の画面に名前として出る。登録者の利用者名は名前として出ない**",
                    "**以前は `client_name` を受け取っても無視し、応答にも入れなかった**（`ClientName` の列は所有者の利用者名のため）。"
                    + "**画面に出す名前の列（`ClientDisplayName`）を別に持ち、そこに入れる**（#430）。"
                    + "**OIDC Registration 1.0 §2 の `client_name` は、利用者に示すクライアントの名前。**",
                    "OIDC Registration 1.0 §2 / RFC 7591 §3.2.1 / #430");

                r.Target("POST registration_endpoint（client_name を付ける）→ GET /authorize（prompt=consent）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    const string displayName = "E2E 表示名 430";

                    r.Step("(1) client_name を付けて登録する");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { UriA })
                        + ",\"client_name\":" + JsonSerializer.Serialize(displayName) + "}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)res.StatusCode).ToString());
                    r.VerifyEqual("応答の client_name は、送った値", displayName, res.String("client_name") ?? "（無い）");

                    r.Step("(2) 返った資格情報で、同意の画面を開く（prompt=consent）");

                    AuthZResponse authz = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", res.String("client_id") },
                        { "redirect_uri", UriA },
                        { "scope", "openid" },
                        { "state", "state-rt43003" },
                        { "nonce", "nonce-rt43003" },
                        { "prompt", "consent" }
                    });

                    r.Verify("同意の画面が出る", authz.NeedsConsent,
                        "同意の画面", authz.NeedsConsent ? "同意の画面" : "**" + authz.ToString() + "**");

                    //  **同意の画面には「こんにちわ、<利用者名>」も出る**ので、名前の欄（`client-name`）だけを見る。
                    Match nameLine = Regex.Match(WebUtility.HtmlDecode(authz.Body ?? ""),
                        "<p id=\"client-name\">(?<text>[^<]*)</p>");

                    r.Verify("名前の欄に、送った client_name が出る",
                        nameLine.Success && nameLine.Groups["text"].Value.Contains(displayName),
                        displayName, nameLine.Success ? nameLine.Groups["text"].Value : "**名前の欄が無い**");

                    r.Verify("名前の欄に、登録者の利用者名は出ない",
                        !nameLine.Success || !nameLine.Groups["text"].Value.Contains(ctx.OwnerName),
                        "出ない", (nameLine.Success && nameLine.Groups["text"].Value.Contains(ctx.OwnerName)) ? "**出た**" : "出ない");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-430.4

        /// <summary>RT-430.4 動的登録の client_name は、GET で返り、PUT で省けば消える。人が読む文字列でなければ断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT43004_client_nameはGETで返りPUTで省けば消え人が読めない値は断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-430.4",
                    "**動的登録の `client_name` は、`GET` で返り、`PUT` で省けば消える。文字列でない値・制御文字（双方向の制御文字を含む）・256 文字を超える名前は `invalid_client_metadata`**",
                    "**`PUT` は全置換**（RFC 7592 §2.2。ほかの登録したメタデータと同じ）。"
                    + "**画面に出す名前なので、人が読む文字列だけを受ける**（RFC 7591 §2。**改行や RLO で表示を偽らせない**。#430 の別モデルのレビューの指摘）。",
                    "RFC 7592 §2.1・§2.2 / RFC 7591 §2・§3.2.2 / #430");

                r.Target("POST・GET・PUT registration_endpoint（client_name）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    const string displayName = "E2E 表示名 430-4";

                    r.Step("(1) client_name を付けて登録し、GET で読む");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { UriA })
                        + ",\"client_name\":" + JsonSerializer.Serialize(displayName) + "}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string uri = created.String("registration_client_uri");
                    string rat = created.String("registration_access_token");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(client, uri, rat);

                    r.VerifyEqual("GET の client_name は、登録した値", displayName, read.String("client_name") ?? "（無い）");

                    r.Step("(2) client_name を省いて PUT する");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(client, uri, rat,
                        DynamicClientRegistration.UpdateMetadata(clientId, null, UriA));

                    r.VerifyEqual("PUT は 200", "200", ((int)updated.StatusCode).ToString());
                    r.Verify("PUT の応答に client_name が無い（消えた）", string.IsNullOrEmpty(updated.String("client_name")),
                        "無い", updated.String("client_name") ?? "無い");

                    JsonResponse reread = await DynamicClientRegistration.ReadAsync(client, uri, rat);

                    r.Verify("GET でも client_name が無い", string.IsNullOrEmpty(reread.String("client_name")),
                        "無い", reread.String("client_name") ?? "無い");

                    foreach (KeyValuePair<string, string> bad in new Dictionary<string, string>()
                    {
                        { "(3) 文字列でない client_name（オブジェクト）", "{\"x\":1}" },
                        { "(4) 双方向の制御文字（RLO）を含む client_name", JsonSerializer.Serialize("abc\u202Edef") },
                        { "(5) 改行を含む client_name", JsonSerializer.Serialize("abc\ndef") },
                        { "(6) 257 文字の client_name", JsonSerializer.Serialize(new string('a', 257)) }
                    })
                    {
                        r.Step(bad.Key);

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token,
                            "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { UriA })
                            + ",\"client_name\":" + bad.Value + "}");

                        r.VerifyEqual("HTTP 400", "400", ((int)res.StatusCode).ToString());
                        r.VerifyEqual("invalid_client_metadata", "invalid_client_metadata", res.Error ?? "（無い）");
                    }

                    r.Step("(7) 対照：256 文字の client_name は登録できる");

                    JsonResponse max = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { UriA })
                        + ",\"client_name\":" + JsonSerializer.Serialize(new string('a', 256)) + "}");

                    r.VerifyEqual("HTTP 201", "201", ((int)max.StatusCode).ToString());
                });

                r.Done();
            }
        }

        #endregion

        #region RT-426.2

        /// <summary>RT-426.2 動的登録でログアウトの URL を登録でき、効き、PUT で省けば消える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT42602_動的登録でログアウトのURLを登録でき効きPUTで省けば消える(string targetKey)
        {
            // **サインアウトするので、使い捨ての利用者で回す**（サインアウトは SecurityStamp を変え、共有のテスト利用者のほかのセッションを終える。#559）。
            await using ThrowawayUser logoutUser = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_logout_");

            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-426.2",
                    "**動的登録で `post_logout_redirect_uris`（2 件）・`frontchannel_logout_uri`・`backchannel_logout_uri` を登録でき、応答と `GET` で返る。"
                    + "`/end_session` は 2 件目へ戻し、`backchannel_logout_uri` へ `logout_token` が届く。`PUT` で省けば消える**",
                    "**3 つとも OIDC の動的登録のメタデータ**（RP-Initiated Logout 1.0 §3.1・Front-Channel Logout 1.0 §2・Back-Channel Logout 1.0 §2.2）。"
                    + "**以前は「RFC 7591 のメタデータではない」として受けず、黙って捨てていた**（#310）。**原典と合わなかったので受ける**（#426）。"
                    + "**動的登録したクライアントへの通知は、行き先のアドレスを確かめる HttpClient で送る**（`OutboundUrlPolicy`。E2E はループバックを許して起動する）。"
                    + "**`PUT` は全置換**（RFC 7592 §2.2 の MUST：省いた項目は消す要求）。",
                    "RP-Initiated Logout 1.0 §3.1 / Back-Channel Logout 1.0 §2.2・§2.5 / Front-Channel Logout 1.0 §2 / RFC 7592 §2.2 / #426");

                r.Target("POST・GET・PUT registration_endpoint（ログアウトの URL）→ 認可 → /end_session → 受信箱");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    const string logoutA = "https://localhost:44300/e2e/rt426/logged_out_a";
                    const string logoutB = "https://localhost:44300/e2e/rt426/logged_out_b";
                    const string frontChannel = "https://localhost:44300/e2e/rt426/fclogout";

                    //  **受け口はサイト自身**（`/Account/BackChannelLogoutClient`。`IsLockedDownTestEndpoints` で閉じる）。**ループバックの https。**
                    //    **動的登録は記号（`test_self_bclogout`）を受けない**（絶対 URI だけ）ので、**このサイトの URL で書く。**
                    //    **`/Account/BackChannelLogoutClient` は、ログアウトの後に戻す先（test_self_logout の `/Home/Index`）と同じ口の根にある。**
                    string logoutReturn = KnownClients.PostLogoutRedirectUri(client);
                    string backChannel = logoutReturn.Substring(0, logoutReturn.Length - "/Home/Index".Length)
                        + "/Account/BackChannelLogoutClient";

                    r.Step("(1) ログアウトの URL を付けて登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, JsonSerializer.Serialize(new Dictionary<string, object>()
                        {
                            { "redirect_uris", new string[] { UriA } },
                            { "post_logout_redirect_uris", new string[] { logoutA, logoutB } },
                            { "frontchannel_logout_uri", frontChannel },
                            { "frontchannel_logout_session_required", true },
                            { "backchannel_logout_uri", backChannel },
                            { "backchannel_logout_session_required", true }
                        }));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString()
                        + ((int)created.StatusCode == 201 ? "" : "（" + (created.ErrorDescription ?? "") + "）"));

                    string[] returned = created.Strings("post_logout_redirect_uris") ?? new string[0];

                    r.VerifyEqual("応答の post_logout_redirect_uris は、送った 2 件",
                        logoutA + " " + logoutB, string.Join(" ", returned));
                    r.VerifyEqual("応答の frontchannel_logout_uri", frontChannel, created.String("frontchannel_logout_uri") ?? "（無い）");
                    r.VerifyEqual("応答の backchannel_logout_uri", backChannel, created.String("backchannel_logout_uri") ?? "（無い）");
                    r.VerifyEqual("応答の backchannel_logout_session_required は true（必ず sid を付ける）",
                        "true", (created.String("backchannel_logout_session_required") ?? "（無い）").ToLower());

                    string clientId = created.String("client_id");
                    string uri = created.String("registration_client_uri");
                    string rat = created.String("registration_access_token");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(client, uri, rat);

                    r.VerifyEqual("GET の backchannel_logout_uri も、登録した値", backChannel, read.String("backchannel_logout_uri") ?? "（無い）");

                    r.Step("(2) 登録したクライアントでトークンを取り、/end_session で 2 件目へ進む（frontchannel_logout_uri の画面を挟む）");

                    //  **受信箱を空にする**（閉じた配備は `WithDcrAsync` が先に Skip している）。
                    JsonResponse box = await client.GetJsonAsync("/Account/BackChannelLogoutBox?clear=true");

                    Assert.True(box.Strings("logout_tokens") != null,
                        "前提: 受信箱（/Account/BackChannelLogoutBox）が読めること");

                    ClientRegistration reg = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = created.String("client_secret"),
                        RedirectUri = UriA
                    };

                    //  **テスト利用者でサインインし直す**（`/end_session` が、`id_token_hint` の利用者といまの利用者が同じと確かめられるように）。
                    await client.SignInAsync(logoutUser.UserName, force: true);

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid email", "state-rt42602", "nonce-rt42602", UriA);

                    Assert.False(string.IsNullOrEmpty(authz.Code),
                        "前提: 認可コードが取得できること（" + authz.ToString() + "）");

                    JsonResponse tokens = await Flows.ExchangeCodeAsync(client, reg, authz.Code, UriA);

                    Assert.False(string.IsNullOrEmpty(tokens.IdToken),
                        "前提: id_token が取得できること（" + tokens.ToString() + "）");

                    System.Net.Http.HttpResponseMessage ended = await client.EndSessionAsync(
                        tokens.IdToken, null, logoutB, "s42602");

                    //  **`frontchannel_logout_uri` を登録したので、応答はリダイレクトではなく、`iframe` を並べた画面（200）になる**（#310 の段階 3。`RT-310.8`）。
                    //    **画面の `iframe` が登録した `frontchannel_logout_uri` を開き、画面の後（meta refresh）に 2 件目へ進む。**
                    r.VerifyEqual("ログアウトの画面が返る（HTTP 200）", "200", ((int)ended.StatusCode).ToString());

                    string endedHtml = WebUtility.HtmlDecode(await ended.Content.ReadAsStringAsync());

                    r.Verify("iframe が、動的登録した frontchannel_logout_uri を開く",
                        Regex.IsMatch(endedHtml, "<iframe[^>]*src=\"" + Regex.Escape(frontChannel) + "\\?"),
                        frontChannel + "?iss=…&sid=…", endedHtml.Contains(frontChannel) ? "在る（iframe の外）" : "**無い**");

                    r.Verify("画面の後に、2 件目（動的登録した値）へ進む",
                        endedHtml.Contains(logoutB + "?state=s42602"),
                        logoutB + "?state=s42602", endedHtml.Contains(logoutB) ? "在る（state が違う）" : "**無い**");

                    r.Step("(3) backchannel_logout_uri に logout_token が届く（背景で送られるので待つ）");

                    bool delivered = false;

                    for (int i = 0; i < 30 && !delivered; i++)
                    {
                        JsonResponse inbox = await client.GetJsonAsync("/Account/BackChannelLogoutBox");

                        foreach (string t in inbox.Strings("logout_tokens") ?? new string[0])
                        {
                            if (Jwt.String(Jwt.Payload(t), "aud") == clientId)
                            {
                                delivered = true;
                            }
                        }

                        if (!delivered)
                        {
                            await Task.Delay(300);
                        }
                    }

                    r.Verify("このクライアント宛ての logout_token が届いた", delivered,
                        "届いた", delivered ? "届いた" : "**届かない**");

                    r.Step("(4) ログアウトの URL を省いて PUT する");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(client, uri, rat,
                        DynamicClientRegistration.UpdateMetadata(clientId, null, UriA));

                    r.VerifyEqual("PUT は 200", "200", ((int)updated.StatusCode).ToString());

                    JsonResponse reread = await DynamicClientRegistration.ReadAsync(client, uri, rat);

                    foreach (string name in new string[] { "post_logout_redirect_uris", "frontchannel_logout_uri", "backchannel_logout_uri" })
                    {
                        r.Verify("GET で " + name + " が無い（消えた）", string.IsNullOrEmpty(reread.String(name)),
                            "無い", reread.String(name) ?? "無い");
                    }
                });

                r.Done();
            }
        }

        #endregion

        #region RT-426.3

        /// <summary>RT-426.3 動的登録のログアウトの URL は、使う側と同じ規則で確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT42603_動的登録のログアウトのURLは使う側と同じ規則で確かめる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-426.3",
                    "**動的登録で、フラグメントを持つ `post_logout_redirect_uris`・https でない `frontchannel_logout_uri`・"
                    + "https でない／内部のアドレスを指す `backchannel_logout_uri`・真偽値でない `*_session_required` は `invalid_client_metadata`。"
                    + "https（ループバックは http）でない `post_logout_redirect_uris`、フラグメントを持つ `frontchannel_logout_uri`・`backchannel_logout_uri`、"
                    + "`redirect_uris` とスキーム・ホスト・ポートの違う `frontchannel_logout_uri` も**",
                    "**`post_logout_redirect_uri` は完全一致で照合する戻り先**なので、`redirect_uris` と同じ形だけを受ける。"
                    + "**さらに https に限る**（**Front-Channel Logout の画面が、リンクと meta refresh に出す**ので、`javascript:` などを登録させない。#426）。"
                    + "**`backchannel_logout_uri` は OP が POST する先**で、**登録する側が決められる**ので、"
                    + "**`jwks_uri`・`request_uris` と同じく、行き先のアドレスも確かめる**（`OutboundUrlPolicy`。#376）。"
                    + "**ログアウトの URL はフラグメントを持たない**（Front-Channel §2・Back-Channel §2.2 の MUST NOT）。"
                    + "**`frontchannel_logout_uri` のスキーム・ホスト・ポートは、登録した `redirect_uris` のどれかと同じ**（Front-Channel §2 の MUST）。",
                    "RFC 7591 §3.2.2 / Front-Channel Logout 1.0 §2 / Back-Channel Logout 1.0 §2.2 / #376 / #426");

                r.Target("POST registration_endpoint（受けてはならないログアウトの URL）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    foreach (KeyValuePair<string, KeyValuePair<string, object>> bad in new Dictionary<string, KeyValuePair<string, object>>()
                    {
                        { "(1) フラグメントを持つ post_logout_redirect_uris",
                            new KeyValuePair<string, object>("post_logout_redirect_uris", new string[] { "https://rp.e2e.example/out#x" }) },
                        { "(2) https でない frontchannel_logout_uri",
                            new KeyValuePair<string, object>("frontchannel_logout_uri", "http://rp.e2e.example/fc") },
                        { "(3) https でない backchannel_logout_uri",
                            new KeyValuePair<string, object>("backchannel_logout_uri", "http://rp.e2e.example/bc") },
                        { "(4) 内部のアドレス（プライベート）を指す backchannel_logout_uri",
                            new KeyValuePair<string, object>("backchannel_logout_uri", "https://10.0.0.1/bc") },
                        { "(5) 真偽値でない backchannel_logout_session_required",
                            new KeyValuePair<string, object>("backchannel_logout_session_required", "true") }
                    })
                    {
                        r.Step(bad.Key);

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token, JsonSerializer.Serialize(new Dictionary<string, object>()
                            {
                                { "redirect_uris", new string[] { UriA } },
                                { bad.Value.Key, bad.Value.Value }
                            }));

                        r.VerifyEqual("HTTP 400", "400", ((int)res.StatusCode).ToString());
                        r.VerifyEqual("invalid_client_metadata", "invalid_client_metadata", res.Error ?? "（無い）");
                    }

                    //  **スキーム・フラグメント・同一オリジン**（#426 の別モデルのレビューの指摘）。**ほかの理由で先に断られていないかを、`error_description` で確かめる。**
                    //    **値はループバック（E2E は許して起動する）か、`redirect_uris`（`UriA`）と同じオリジンにして、確かめたい理由だけで断られるようにする。**
                    foreach (KeyValuePair<string, KeyValuePair<KeyValuePair<string, object>, string>> bad in new Dictionary<string, KeyValuePair<KeyValuePair<string, object>, string>>()
                    {
                        { "(6) javascript: の post_logout_redirect_uris（ログアウトの画面がリンクに出す）",
                            new KeyValuePair<KeyValuePair<string, object>, string>(
                                new KeyValuePair<string, object>("post_logout_redirect_uris", new string[] { "javascript:void(426)" }), "absolute https URI") },
                        { "(7) http（ループバックでない）の post_logout_redirect_uris",
                            new KeyValuePair<KeyValuePair<string, object>, string>(
                                new KeyValuePair<string, object>("post_logout_redirect_uris", new string[] { "http://rp.e2e.example/out" }), "absolute https URI") },
                        { "(8) フラグメントを持つ frontchannel_logout_uri（redirect_uris と同じオリジン）",
                            new KeyValuePair<KeyValuePair<string, object>, string>(
                                new KeyValuePair<string, object>("frontchannel_logout_uri", "https://localhost:44300/e2e/rt426/fc#f"), "fragment") },
                        { "(9) redirect_uris とホストの違う frontchannel_logout_uri",
                            new KeyValuePair<KeyValuePair<string, object>, string>(
                                new KeyValuePair<string, object>("frontchannel_logout_uri", "https://rp.e2e.example/fc"), "same as one of the redirect_uris") },
                        { "(10) フラグメントを持つ backchannel_logout_uri（ループバック）",
                            new KeyValuePair<KeyValuePair<string, object>, string>(
                                new KeyValuePair<string, object>("backchannel_logout_uri", "https://localhost:44300/e2e/rt426/bc#f"), "fragment") }
                    })
                    {
                        r.Step(bad.Key);

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token, JsonSerializer.Serialize(new Dictionary<string, object>()
                            {
                                { "redirect_uris", new string[] { UriA } },
                                { bad.Value.Key.Key, bad.Value.Key.Value }
                            }));

                        r.VerifyEqual("HTTP 400", "400", ((int)res.StatusCode).ToString());
                        r.VerifyEqual("invalid_client_metadata", "invalid_client_metadata", res.Error ?? "（無い）");
                        r.Verify("断る理由（error_description）", (res.ErrorDescription ?? "").Contains(bad.Value.Value),
                            "「" + bad.Value.Value + "」を含む", res.ErrorDescription ?? "（無い）");
                    }
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.2

        /// <summary>RT-307.2 トークンが無ければ 401、scope が足りなければ 403</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30702_トークンが無ければ401scopeが足りなければ403(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.2",
                    "トークンが無ければ `401`、scope が足りなければ `403` ＋ `insufficient_scope`",
                    "**この口は、クライアント登録を作れる。**"
                    + "**誰でも叩けてはならないし、普通のアクセス トークンでも叩けてはならない。**"
                    + "**専用 scope（`client_registration`）は、登録に明記したクライアントにしか出さない** — "
                    + "**他の scope の「登録が無ければ制限しない」とは逆の倒し方である。**",
                    "RFC 6750 §3.1（invalid_token / insufficient_scope）/ #307");

                r.Target("POST registration_endpoint（トークン無し／scope 違いのトークン）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) Bearer を付けずに叩く");

                    JsonResponse none = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, null, DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)none.StatusCode).ToString());

                    r.Verify("WWW-Authenticate: Bearer が付く",
                        (none.Header("WWW-Authenticate") ?? "").StartsWith("Bearer"),
                        "付く", none.Header("WWW-Authenticate") ?? "**付かない**");

                    r.Step("(2) 出来合いでない（偽の）トークンで叩く");

                    JsonResponse bad = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, "not-a-token", DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)bad.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_token",
                        "invalid_token", bad.String("error") ?? "（無い）");

                    r.Step("(3) 専用 scope を持たないトークンで叩く");

                    //  **同じクライアントで、専用 scope を要求せずに取る。**
                    //    **登録には `client_registration` だけを許しているので、**
                    //    **他の scope を頼むと scope が 1 つも付かないトークンになる。**
                    JsonResponse other = await DynamicClientRegistration.TokenAsync(
                        client, ctx.ApiClientId, ctx.ApiClientSecret,
                        ctx.OwnerName, ctx.Password, "openid email");

                    string otherToken = other.String("access_token");

                    Assert.False(string.IsNullOrEmpty(otherToken),
                        "前提: scope 違いのトークンが取れること");

                    JsonResponse insufficient = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, otherToken, DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 403", "403",
                        ((int)insufficient.StatusCode).ToString());

                    r.VerifyEqual("error は insufficient_scope",
                        "insufficient_scope", insufficient.String("error") ?? "（無い）");

                    r.Note("**`client_registration` は、登録に明記していなければ出さない。** "
                        + "**「登録が無ければ制限しない」を当てはめると、"
                        + "`scope` を登録していない既存のクライアントが全て、"
                        + "ROPC で登録を作れることになる。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.3

        /// <summary>RT-307.3 2 件目以降も登録でき、別々に使える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30703_2件目以降も登録でき別々に使える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.3",
                    "**1 利用者 n クライアント** — 2 件目以降も登録でき、**別々に使え、別々に消せる**",
                    "**段階 1 では 2 件目を `403` ＋ `access_denied` で断っていた。** "
                    + "**絞っていたのは仕様の要求ではなく、器の都合である** — "
                    + "**所有者が `Users.ClientID`（1 枠・NOT NULL・一意索引）だった。** "
                    + "**段階 5-a で `Saml2OAuth2Data.OwnerUserId`（行ごと）へ移したので、縛りが外れた。** "
                    + "**201 が 2 回返るだけでは足りない** — "
                    + "**2 つが本当に別の登録として生きていること**（**資格情報が違い、"
                    + "片方を消してももう片方が動くこと**）**まで測る。**",
                    "RFC 7591 §3.1 / §3.2.1 / RFC 7592 §2.3 / #307 の段階 5-a");

                r.Target("POST registration_endpoint（同じ利用者で 2 回）→ 両方で認可 → 片方を DELETE");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 1 件目を登録する");

                    JsonResponse first = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)first.StatusCode).ToString());

                    r.Step("(2) 同じトークンで 2 件目も登録できる");

                    JsonResponse second = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata(UriB));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)second.StatusCode).ToString());

                    r.Step("(3) 2 つは別の登録である（資格情報が違う）");

                    string firstId = first.String("client_id");
                    string secondId = second.String("client_id");

                    r.Verify("client_id が違う",
                        !string.IsNullOrEmpty(firstId) && firstId != secondId,
                        "違う", (firstId == secondId) ? "**同じ**" : "違った（値は伏せる）");

                    r.Verify("client_secret が違う",
                        first.String("client_secret") != second.String("client_secret"),
                        "違う", "違った（値は伏せる）");

                    r.Verify("registration_access_token が違う",
                        first.String("registration_access_token")
                            != second.String("registration_access_token"),
                        "違う", "違った（値は伏せる）");

                    r.Step("(4) どちらでも認可コードが取れる（それぞれの折り返し先で）");

                    ClientRegistration one = new ClientRegistration()
                    {
                        ClientId = firstId,
                        ClientSecret = first.String("client_secret"),
                        RedirectUri = UriA
                    };

                    ClientRegistration two = new ClientRegistration()
                    {
                        ClientId = secondId,
                        ClientSecret = second.String("client_secret"),
                        RedirectUri = UriB
                    };

                    AuthZResponse authzOne = await Flows.AuthorizeCodeAsync(
                        client, one, "openid email", "state-n1", "nonce-n1", UriA);

                    r.Verify("1 件目で code が取れる", !string.IsNullOrEmpty(authzOne.Code),
                        "取れる", string.IsNullOrEmpty(authzOne.Code)
                            ? "**取れない**（error=" + (authzOne.Error ?? "なし") + "）" : "取れた");

                    AuthZResponse authzTwo = await Flows.AuthorizeCodeAsync(
                        client, two, "openid email", "state-n2", "nonce-n2", UriB);

                    r.Verify("2 件目で code が取れる", !string.IsNullOrEmpty(authzTwo.Code),
                        "取れる", string.IsNullOrEmpty(authzTwo.Code)
                            ? "**取れない**（error=" + (authzTwo.Error ?? "なし") + "）" : "取れた");

                    r.Step("(5) 1 件目を DELETE しても、2 件目は生きている");

                    JsonResponse deleted = await DynamicClientRegistration.DeleteAsync(
                        client, first.String("registration_client_uri"),
                        first.String("registration_access_token"));

                    r.VerifyEqual("DELETE は 204", "204", ((int)deleted.StatusCode).ToString());

                    JsonResponse readTwo = await DynamicClientRegistration.ReadAsync(
                        client, second.String("registration_client_uri"),
                        second.String("registration_access_token"));

                    r.VerifyEqual("2 件目は GET で読める（200）", "200",
                        ((int)readTwo.StatusCode).ToString());

                    AuthZResponse authzTwoAgain = await Flows.AuthorizeCodeAsync(
                        client, two, "openid email", "state-n3", "nonce-n3", UriB);

                    r.Verify("2 件目で、まだ code が取れる", !string.IsNullOrEmpty(authzTwoAgain.Code),
                        "取れる", string.IsNullOrEmpty(authzTwoAgain.Code)
                            ? "**取れない（1 件目の DELETE で壊れた）**" : "取れた");

                    r.Note("**`POST` を upsert にはしていない。** "
                        + "**2 回 `POST` すれば、2 件の別の登録になる**（それが n 件である）。"
                        + "**特定の登録を直すのは RFC 7592 の `PUT`**（段階 2）。");

                    r.Note("**上限は設けていない**（設定キーも増やしていない）。"
                        + "**洪水はレート制限で受ける**（#305 の段階 3。口の名前 `register`）。");

                    r.Note("**管理画面は、まだ 1 件だけを扱う**（段階 5-a-1）。"
                        + "**API から 2 件作った利用者が画面で保存すると、画面が扱う 1 件に寄る** — "
                        + "**一覧にするのは段階 5-a-2。**");

                    r.Step("(6) 所有者を消すと、その人の登録は全部消える");

                    //  **新しい外部キー**（`OwnerUserId` → `Users.Id` の `ON DELETE CASCADE`）
                    //    **と、`Register` が所有者を書いていることを、同時に押さえる。**
                    //
                    //  **以前は `Saml2OAuth2Data.ClientID` → `Users.ClientID` の外部キー**で、
                    //    **同じ効き方だった**（1 件だけ消えた）。
                    //    **n 件になったので、「全部消える」ことを測る必要がある。**
                    //
                    //  **`WithDcrAsync` の後始末でも同じ利用者を消す**（二重になるが、無害）。
                    await UsersAdmin.DeleteByUserNameAsync(admin, ctx.OwnerName);

                    JsonResponse goneOne = await DynamicClientRegistration.ReadAsync(
                        client, first.String("registration_client_uri"),
                        first.String("registration_access_token"));

                    r.VerifyEqual("1 件目は、もう読めない（401）", "401",
                        ((int)goneOne.StatusCode).ToString());

                    JsonResponse goneTwo = await DynamicClientRegistration.ReadAsync(
                        client, second.String("registration_client_uri"),
                        second.String("registration_access_token"));

                    r.VerifyEqual("2 件目も、もう読めない（401）", "401",
                        ((int)goneTwo.StatusCode).ToString());

                    r.Note("**行が無くなるので `401`**（`404` ではない。RFC 7592 §2.1 の MUST）。"
                        + "**撃ち分けると「在るが触れない」ことが外から分かる**ためである。");

                    r.Note("**所有者を書いていなければ、ここで落ちる** — "
                        + "**`OwnerUserId` が空の登録は、利用者を消しても残る**"
                        + "（**種データが、わざとその立場に在る**）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.4

        /// <summary>RT-307.4 メタデータの誤りは 400</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30704_メタデータの誤りは400になる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.4",
                    "メタデータの誤りは `400`（`invalid_redirect_uri` / `invalid_client_metadata`）",
                    "**知らないメタデータは無視してよい**（RFC 7591 §3.2.1）が、"
                    + "**無視すると黙って弱くなるものは断る。**"
                    + "**`jwks_uri` は受け付けるようになった**（#309 の段階 1）が、"
                    + "**読めない URL は、登録のその場で断る** — "
                    + "**受け取って無視すると、`private_key_jwt`（#239）や "
                    + "Request Object（JAR）の検証が、登録したつもりの鍵で通らなくなる。**",
                    "RFC 7591 §3.2.1 / §3.2.2 / RFC 6749 §3.1.2 / #307");

                r.Target("POST registration_endpoint（誤ったメタデータ）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) redirect_uris が無い");

                    JsonResponse noUri = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, "{}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)noUri.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_redirect_uri",
                        "invalid_redirect_uri", noUri.String("error") ?? "（無い）");

                    r.Step("(2) redirect_uri にフラグメントが付いている");

                    JsonResponse fragment = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriA + "#x"));

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)fragment.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_redirect_uri",
                        "invalid_redirect_uri", fragment.String("error") ?? "（無い）");

                    r.Step("(3) 相対 URI は通らない");

                    JsonResponse relative = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata("/e2e/rt307/relative"));

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)relative.StatusCode).ToString());

                    r.Step("(4) 読めない jwks_uri は受け付けない（#309 の段階 1）");

                    JsonResponse jwksUri = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"jwks_uri\":\"https://localhost:44300/e2e/rt307/jwks\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)jwksUri.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata",
                        "invalid_client_metadata", jwksUri.String("error") ?? "（無い）");

                    r.Note("**この URL には JWK Set が無い**（この配備自身の、存在しないパス）。"
                        + "**登録の口は取りに行って、読めなければ断る**（#309 の決め (B)）。"
                        + "**読める `jwks_uri` を登録して使うところは `RT-309.*`** で測る。");

                    r.Step("(5) 壊れた software_statement は受け付けない（段階 4）");

                    JsonResponse statement = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"software_statement\":\"eyJ.eyJ.sig\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)statement.StatusCode).ToString());

                    //  **期待するコードは、配備に依る**（#307 の段階 4）。
                    //    **信頼する発行者を設定していれば「壊れている」**
                    //    （`invalid_software_statement`。この値は JWT として読めない）。
                    //    **1 件も設定していなければ「信頼していない」**
                    //    （`unapproved_software_statement`。**従来どおり**）。
                    //  **どちらでも `400` で、登録は作られない** — それがこのケースの観点である。
                    string expectedStatementError =
                        string.IsNullOrEmpty(ClientRegistrationTests.SoftwareStatementIssuer())
                            ? "unapproved_software_statement" : "invalid_software_statement";

                    r.VerifyEqual("error は " + expectedStatementError,
                        expectedStatementError, statement.String("error") ?? "（無い）");

                    r.Step("(6) response_types と grant_types が噛み合っていない");

                    JsonResponse mismatch = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"response_types\":[\"code\"],"
                        + "\"grant_types\":[\"refresh_token\"]}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)mismatch.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata",
                        "invalid_client_metadata", mismatch.String("error") ?? "（無い）");

                    r.Step("(7) 専用 scope は、動的登録では付けられない");

                    JsonResponse escalate = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"" + DynamicClientRegistration.Scope + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)escalate.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata",
                        "invalid_client_metadata", escalate.String("error") ?? "（無い）");

                    r.Note("**自分と同じ強さの scope を、自分で配らせない。** "
                        + "**`client_registration` を動的登録で付けられるようにすると、"
                        + "権限を際限なく増やせる。** "
                        + "**配るのは、管理画面か構成ファイルからだけ**にしてある。");

                    r.Step("(8) auth（同意画面を出さない）も、動的登録では付けられない");

                    JsonResponse skipConsent = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid auth\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)skipConsent.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata",
                        "invalid_client_metadata", skipConsent.String("error") ?? "（無い）");

                    r.Note("**同意画面を飛ばすかは、登録を管理する人が決める**（#294）。"
                        + "**自分で `auth` を登録できると、クライアントが決めることになる。**");

                    r.Step("(9) どの誤りでも、登録は作られていない");

                    JsonResponse ok = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("この後で、正しい要求は 201 になる",
                        "201", ((int)ok.StatusCode).ToString());
                });

                r.Done();
            }
        }

        #endregion

        #region RT-437.1

        /// <summary>RT-437.1 file の形の redirect_uri は、OS によらず断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT43701_fileの形のredirect_uriはOSによらず断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-437.1",
                    "`//host`・`C:/x`・`file:///`・符号化していない非 ASCII の `redirect_uri` は `400`（`invalid_redirect_uri`）",
                    "**.NET の `Uri.TryCreate` は、`//host`・`C:/x` を `file` の絶対 URI として読む**（Windows でも。"
                    + "Linux では `/` で始まる相対パスも。`RT-307.4` の (3)）。"
                    + "**書かれたとおりの絶対 URI でなければ断り、`file` のスキームも断る**（OS によらない）。"
                    + "**非 ASCII は、`IsWellFormedUriString` が .NET Framework と .NET で分かれるので、文字で断る**（両版で揃える）",
                    "RFC 6749 §3.1.2 / RFC 3986 §2 / #437");

                r.Target("POST registration_endpoint（file の形の redirect_uri）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    foreach (KeyValuePair<string, string> c in new KeyValuePair<string, string>[]
                    {
                        new KeyValuePair<string, string>("(1) // で始まる値（ホストだけの相対参照）", "//localhost:44300/e2e/rt437/unc"),
                        new KeyValuePair<string, string>("(2) ドライブ文字で始まる値", "C:/e2e/rt437/drive"),
                        new KeyValuePair<string, string>("(3) file のスキーム", "file:///e2e/rt437/file"),
                    })
                    {
                        r.Step(c.Key);

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token, DynamicClientRegistration.Metadata(c.Value));

                        r.VerifyEqual("HTTP の状態は 400", "400", ((int)res.StatusCode).ToString());

                        r.VerifyEqual("error は invalid_redirect_uri",
                            "invalid_redirect_uri", res.String("error") ?? "（無い）");
                    }

                    r.Step("(4) カスタム スキーム（ネイティブ アプリ。RFC 8252 §7.1）は通す");

                    JsonResponse custom = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata("com.example.rt437:/cb"));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)custom.StatusCode).ToString());

                    r.Step("(5) 符号化していない非 ASCII の文字は、両版とも断る（符号化した形は通す）");

                    JsonResponse raw = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata("https://localhost:44300/e2e/rt437/日本"));

                    r.VerifyEqual("符号化していない値は 400", "400", ((int)raw.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_redirect_uri",
                        "invalid_redirect_uri", raw.String("error") ?? "（無い）");

                    JsonResponse encoded = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata("https://localhost:44300/e2e/rt437/%E6%97%A5%E6%9C%AC"));

                    r.VerifyEqual("符号化した値は 201", "201", ((int)encoded.StatusCode).ToString());
                });

                r.Done();
            }
        }

        #endregion

        #region RT-459.1

        /// <summary>RT-459.1 redirect_uris 以外の URI の項目は、http・https の絶対 URI だけを受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT45901_redirect_uris以外のURIの項目はhttpかhttpsだけを受ける(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-459.1",
                    "`redirect_uris` 以外の URI の項目（9 つ）は、http・https の絶対 URI だけを受ける（符号化していない非 ASCII・`javascript:`・`data:`・`file:` は `400`）",
                    "**RFC 7591 §2 は、これらを Web ページ・画像・文書・鍵の URL と定める。**"
                    + "**以前は `IsWellFormedUriString` だけで判定し、`javascript:`・`data:`・`file:` も登録でき**（使う箇所では絞っていた）、"
                    + "**符号化していない非 ASCII を、net48 版は断り net10.0 版は受けていた**（.NET Framework と .NET で結果が分かれる）。"
                    + "**読み方を Open棟梁 の `UriOperator.TryCreateAbsoluteUri` にそろえ、両版で同じに断る**。"
                    + "**ほかの理由で先に断られていないかを、`error_description` で確かめる**",
                    "RFC 7591 §2 / RFC 3986 §2 / #459");

                r.Target("POST registration_endpoint（redirect_uris 以外の URI の項目）");

                const string reason = "absolute http or https URI";
                const string nonAscii = "https://localhost:44300/e2e/rt459/日本";

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    List<KeyValuePair<string, KeyValuePair<string, object>>> cases = new List<KeyValuePair<string, KeyValuePair<string, object>>>();

                    //  **9 つの項目それぞれに、符号化していない非 ASCII と `javascript:` を送る。**
                    foreach (string name in new string[]
                    {
                        "jwks_uri", "sector_identifier_uri", "frontchannel_logout_uri", "backchannel_logout_uri",
                        "client_uri", "logo_uri", "tos_uri", "policy_uri"
                    })
                    {
                        cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                            name + "：符号化していない非 ASCII", new KeyValuePair<string, object>(name, nonAscii)));
                        cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                            name + "：javascript:", new KeyValuePair<string, object>(name, "javascript:void(459)")));
                    }

                    cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                        "request_uris：符号化していない非 ASCII", new KeyValuePair<string, object>("request_uris", new string[] { nonAscii })));
                    cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                        "request_uris：javascript:", new KeyValuePair<string, object>("request_uris", new string[] { "javascript:void(459)" })));

                    //  **ほかのスキームは、画面に出す項目の 1 つで測る**（判定は 9 つで同じ関数）。
                    cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                        "logo_uri：data:", new KeyValuePair<string, object>("logo_uri", "data:image/png;base64,iVBORw0KGgo=")));
                    cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                        "logo_uri：file:", new KeyValuePair<string, object>("logo_uri", "file:///e2e/rt459/logo.png")));
                    cases.Add(new KeyValuePair<string, KeyValuePair<string, object>>(
                        "logo_uri：IDN のホスト（Punycode にしていない）", new KeyValuePair<string, object>("logo_uri", "https://例.jp/e2e/rt459/logo.png")));

                    int i = 0;

                    foreach (KeyValuePair<string, KeyValuePair<string, object>> bad in cases)
                    {
                        r.Step("(" + (++i).ToString() + ") " + bad.Key);

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token, JsonSerializer.Serialize(new Dictionary<string, object>()
                            {
                                { "redirect_uris", new string[] { UriA } },
                                { bad.Value.Key, bad.Value.Value }
                            }));

                        r.VerifyEqual("HTTP 400", "400", ((int)res.StatusCode).ToString());
                        r.VerifyEqual("invalid_client_metadata", "invalid_client_metadata", res.Error ?? "（無い）");
                        r.Verify("断る理由（error_description）", (res.ErrorDescription ?? "").Contains(reason),
                            "「" + reason + "」を含む", res.ErrorDescription ?? "（無い）");
                    }

                    r.Step("(" + (++i).ToString() + ") 符号化した非 ASCII（https）の logo_uri は通す");

                    JsonResponse encoded = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, JsonSerializer.Serialize(new Dictionary<string, object>()
                        {
                            { "redirect_uris", new string[] { UriA } },
                            { "logo_uri", "https://localhost:44300/e2e/rt459/%E6%97%A5%E6%9C%AC.png" }
                        }));

                    r.VerifyEqual("HTTP 201", "201", ((int)encoded.StatusCode).ToString());
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.5

        /// <summary>RT-307.5 専用トークンは scope も有効期限も絞られている</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30705_専用トークンはscopeも有効期限も絞られている(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.5",
                    "管理 API 専用のアクセス トークンは、scope も有効期限も絞られている",
                    "**配備ぜんたいの `OAuth2AccessTokenExpireTimeSpanFromMinutes`（既定 360 分）では長すぎる** — "
                    + "**この口は、人の操作より CI から叩く想定**で、長く持たせる理由が無い。"
                    + "**scope も混ぜない** — **登録を作れる権限を持ったトークンが、"
                    + "利用者の属性を読む用途でも使い回されると、寿命を短くした意味が薄れる。**",
                    "RFC 6749 §3.3 / #307");

                r.Target("POST /token（grant_type=password、scope=client_registration）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 専用 scope を、他の scope と一緒に要求する");

                    JsonResponse res = await DynamicClientRegistration.TokenAsync(
                        client, ctx.ApiClientId, ctx.ApiClientSecret,
                        ctx.OwnerName, ctx.Password,
                        "openid email " + DynamicClientRegistration.Scope);

                    string accessToken = res.String("access_token");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: アクセス トークンが取れること");

                    JsonElement payload = Jwt.Payload(accessToken);
                    List<string> scopes = Jwt.Scopes(payload);

                    r.VerifyEqual("scope は専用の 1 本だけ",
                        DynamicClientRegistration.Scope, string.Join(" ", scopes));

                    r.Step("(2) 有効期限が、配備ぜんたいの値より短い");

                    long iat = long.Parse(Jwt.String(payload, "iat"));
                    long exp = long.Parse(Jwt.String(payload, "exp"));
                    long lifetime = exp - iat;

                    r.Observe("exp - iat（秒）", lifetime.ToString());

                    r.Verify("1 時間より短い", lifetime < 3600,
                        "短い", lifetime.ToString() + " 秒");

                    r.Note("**既定は 300 秒**（`DcrAccessTokenExpireTimeSpanFromSeconds`。"
                        + "**未設定・0 以下なら既定値に倒す**）。"
                        + "**ここで値そのものを突き合わせないのは、配備で変えられる設定だから**である。");

                    r.Step("(3) 応答の expires_in も、絞った期限を言う（#294）");

                    //  **以前は常に配備ぜんたいの期限（既定 360 分）を返していた。**
                    //    **クライアントは expires_in を見て使い続けるので、切れたトークンを出すことになる。**
                    string expiresIn = res.String("expires_in");
                    bool parsed = long.TryParse(expiresIn, out long seconds);

                    r.Verify("expires_in が exp - iat と一致する（差が 5 秒以内）",
                        parsed && Math.Abs(seconds - lifetime) <= 5,
                        lifetime.ToString() + " 秒",
                        "expires_in = " + (expiresIn ?? "なし"));
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.6

        /// <summary>RT-307.6 登録した response_types が効く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30706_登録したresponse_typesが効く(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.6",
                    "登録した `response_types` が、認可エンドポイントで効く",
                    "**保存して返すだけにはしない。**"
                    + "**登録が「`code` だけ」と言っているのに認可サーバが `token` も通すのでは、"
                    + "登録の意味が無い。**"
                    + "**絞りは認可エンドポイントで効く** — **利用者を操作させる前に断る**ため。"
                    + "**`ClientModePolicy`（登録種別で、その経路を許すか）の手前に 1 段置いてある。**",
                    "RFC 7591 §2（response_types）/ RFC 6749 §4.1.2.1（unauthorized_client）/ #307");

                r.Target("GET /authorize（登録に無い response_type）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    //  **管理画面で登録したクライアントで測る。**
                    //    **`redirect_uri` の照合が先に効く**（#187。誤りを RP へ返せるようにするため）ので、
                    //    **`redirect_uri_token` の列が空のクライアントでは `invalid_request` になり、**
                    //    **`response_types` の絞りまで届かない。**
                    //    **`WithDcrAsync` が、両方の列を登録し、`response_types` を `code` だけにしてある。**

                    r.Step("(1) 登録した response_type（code）は通る");

                    AuthZResponse code = await client.AuthorizeAndGrantAsync(
                        new Dictionary<string, string>()
                        {
                            { "response_type", "code" },
                            { "client_id", ctx.ApiClientId },
                            { "scope", "openid" },
                            { "state", "state-ok" },
                            { "nonce", "nonce-ok" },
                            { "redirect_uri", UriA }
                        });

                    r.Verify("code が返る", !string.IsNullOrEmpty(code.Code),
                        "返る", string.IsNullOrEmpty(code.Code)
                            ? "**返らない（error=" + (code.Error ?? "なし") + "）**" : "返った");

                    r.Step("(2) 登録に無い response_type（token）は断られる");

                    AuthZResponse implicitFlow = await client.AuthorizeAsync(
                        new Dictionary<string, string>()
                        {
                            { "response_type", "token" },
                            { "client_id", ctx.ApiClientId },
                            { "scope", "openid" },
                            { "state", "state-ng" },
                            { "nonce", "nonce-ng" },
                            { "redirect_uri", UriB }
                        });

                    r.VerifyEqual("error は unauthorized_client",
                        "unauthorized_client", implicitFlow.Get("error") ?? "（無い）");

                    r.Observe("error_description",
                        implicitFlow.Get("error_description") ?? "（無い）");

                    r.Note("**列が空なら絞らない**（#198 と同じ倒し方）。"
                        + "**既存の登録はこの列を持たないので、"
                        + "RFC 7591 §2 の既定（`code`）を当てはめてはならない** — "
                        + "**当てはめると「`code` 以外が通らなくなる」破壊になる。** "
                        + "**既定を書き込むのは、動的登録で作るときだけ。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.7

        /// <summary>RT-307.7 登録した grant_types が効く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30707_登録したgrant_typesが効く(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.7",
                    "登録した `grant_types` が、トークン エンドポイントで効く",
                    "**`grant_types` と `response_types` は別物である。**"
                    + "**認可エンドポイントは `response_types` を見る**が、"
                    + "**どのグラントでトークンを出すかは `grant_types` で決まる。**"
                    + "**`ClientModePolicy`（登録種別 × 証明）の手前に 1 段置いてある** — "
                    + "**`ClientModePolicy` は AS の方針、`grant_types` は RP の申告**であり、"
                    + "**役割が違う。**",
                    "RFC 7591 §2（grant_types）/ RFC 6749 §5.2（unauthorized_client）/ #307");

                r.Target("POST /token（登録に無い grant_type）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    //  **`WithDcrAsync` の管理 API 用クライアントは、`grant_types` に
                    //    `password` だけを登録してある**（ROPC で使うため）。
                    //    **`authorization_code` は登録していない。**

                    r.Step("(1) 認可コードは取れる（認可エンドポイントは grant_types を見ない）");

                    AuthZResponse code = await client.AuthorizeAndGrantAsync(
                        new Dictionary<string, string>()
                        {
                            { "response_type", "code" },
                            { "client_id", ctx.ApiClientId },
                            { "scope", "openid" },
                            { "state", "state-gt" },
                            { "nonce", "nonce-gt" },
                            { "redirect_uri", UriA }
                        });

                    r.Verify("code が返る", !string.IsNullOrEmpty(code.Code),
                        "返る", string.IsNullOrEmpty(code.Code)
                            ? "**返らない（error=" + (code.Error ?? "なし") + "）**" : "返った");

                    r.Step("(2) その code の交換は、unauthorized_client で断られる");

                    JsonResponse exchanged = await client.TokenAsync(
                        new Dictionary<string, string>()
                        {
                            { "grant_type", "authorization_code" },
                            { "code", code.Code },
                            { "client_id", ctx.ApiClientId },
                            { "client_secret", ctx.ApiClientSecret },
                            { "redirect_uri", UriA }
                        });

                    r.Verify("access_token を返さない",
                        string.IsNullOrEmpty(exchanged.String("access_token")),
                        "返さない", string.IsNullOrEmpty(exchanged.String("access_token"))
                            ? "返さなかった" : "**返してしまった**");

                    r.VerifyEqual("error は unauthorized_client",
                        "unauthorized_client", exchanged.String("error") ?? "（無い）");

                    r.Observe("error_description", exchanged.String("error_description") ?? "（無い）");

                    r.Step("(3) 登録した grant_type（password）は通る");

                    JsonResponse ropc = await DynamicClientRegistration.TokenAsync(
                        client, ctx.ApiClientId, ctx.ApiClientSecret,
                        ctx.OwnerName, ctx.Password);

                    r.Verify("access_token が返る",
                        !string.IsNullOrEmpty(ropc.String("access_token")),
                        "返る", string.IsNullOrEmpty(ropc.String("access_token"))
                            ? "**返らない（error=" + (ropc.String("error") ?? "なし") + "）**" : "返った");

                    r.Note("**列が空なら絞らない。** "
                        + "**通しの大半が、この経路（列を持たない既存の登録）で回っている。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.8

        /// <summary>RT-307.8 登録した scope が効く（DB に登録したクライアントでも）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30708_登録したscopeが効く(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.8",
                    "登録した `scope` が、DB に登録したクライアントでも効く",
                    "**これまで、クライアントごとの `scope` の絞りは"
                    + "構成ファイルのクライアントにしか効いていなかった** — "
                    + "**`Helper.GetClientScopes` が構成ファイル（`OAuth2ClientsInformation`）"
                    + "だけを見ていたため、DB に登録したクライアントは「登録が無い」扱いになり、"
                    + "#198 の後半（クライアントごとの絞り）が一切効かなかった**"
                    + "（`scopes_supported` の絞りだけが効いていた）。"
                    + "**#307 の段階 1 で `Scopes` の列を足し、DB も見るようにした。**",
                    "RFC 7591 §2（scope）/ RFC 6749 §3.3 / #198 / #307");

                r.Target("POST /token（登録に無い scope を要求する）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) scope を openid だけにして登録する");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"response_types\":[\"code\"],"
                        + "\"grant_types\":[\"authorization_code\"],"
                        + "\"scope\":\"openid\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)res.StatusCode).ToString());

                    r.VerifyEqual("応答の scope は openid", "openid", res.String("scope") ?? "（無い）");

                    ClientRegistration registered = new ClientRegistration()
                    {
                        ClientId = res.String("client_id"),
                        ClientSecret = res.String("client_secret"),
                        RedirectUri = UriA
                    };

                    r.Step("(2) 登録に無い scope（email）も一緒に要求する");

                    AuthZResponse withEmail = await Flows.AuthorizeCodeAsync(
                        client, registered, "openid email", "state-sc", "nonce-sc", UriA);

                    Assert.False(string.IsNullOrEmpty(withEmail.Code),
                        "前提: openid email を要求しても認可コードが取れること");

                    JsonResponse tokenWithEmail = await Flows.ExchangeCodeAsync(
                        client, registered, withEmail.Code, UriA);

                    string accessToken = tokenWithEmail.String("access_token");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: アクセス トークンが取れること"
                        + "（error=" + (tokenWithEmail.String("error") ?? "なし") + "）");

                    List<string> scopes = Jwt.Scopes(Jwt.Payload(accessToken));

                    r.Observe("トークンに載った scope", string.Join(" ", scopes));

                    r.VerifyEqual("登録した openid は載る", "True",
                        scopes.Contains("openid").ToString());

                    r.VerifyEqual("登録に無い email は載らない", "False",
                        scopes.Contains("email").ToString());

                    r.Note("**断る（`invalid_scope`）のではなく、外す** — "
                        + "**RFC 6749 §3.3 : 認可サーバは、要求されたスコープの"
                        + "一部または全部を無視してよい**（#198 と同じ倒し方）。 "
                        + "**列が空なら絞らない。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.9

        /// <summary>RT-307.9 登録を読める（RFC 7592 §2.1）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30709_登録を読める(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.9",
                    "`registration_client_uri` を `GET` すると、登録の全体が返る",
                    "**登録の応答は 1 回しか返らない** — "
                    + "**RP が自分の登録を確かめる口が無いと、"
                    + "「登録したつもりの値」と「実際に登録された値」の食い違いに気付けない**"
                    + "（**RFC 7591 §3.2.1 は、サーバが値を拒否・置換してよい**としている）。"
                    + "**`client_secret` は返さない** — **トークンが漏れても、秘密は漏らさない。**",
                    "RFC 7592 §2.1 / §3 / #307 の段階 2");

                r.Target("GET registration_client_uri（registration_access_token を Bearer に付ける）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 登録する（応答に管理の口と、その鍵が入る）");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid email\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Verify("registration_access_token が返る（§3 で REQUIRED）",
                        !string.IsNullOrEmpty(registrationAccessToken),
                        "返る", string.IsNullOrEmpty(registrationAccessToken)
                            ? "**返らない**" : "返った（値は出さない）");

                    r.Verify("registration_client_uri が返る（§3 で REQUIRED）",
                        !string.IsNullOrEmpty(registrationClientUri),
                        "返る", registrationClientUri ?? "**返らない**");

                    r.Verify("registration_client_uri は client_id で終わる（絶対 URI）",
                        registrationClientUri != null
                            && registrationClientUri.EndsWith("/" + clientId),
                        "終わる", (registrationClientUri == null)
                            ? "**返らない**"
                            : (registrationClientUri.EndsWith("/" + clientId)
                                ? "終わっている" : "**終わっていない**"));

                    r.Step("(2) その口を読む");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)read.StatusCode).ToString());

                    r.VerifyEqual("client_id は変わらない（§2.1 の MUST）",
                        clientId, read.String("client_id") ?? "（無い）");

                    r.VerifyEqual("redirect_uris が返る", "True",
                        read.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("scope が返る", "openid email",
                        read.String("scope") ?? "（無い）");

                    r.VerifyEqual("grant_types が返る", "True",
                        read.ArrayContains("grant_types", "authorization_code").ToString());

                    r.VerifyEqual("registration_client_uri が返る（§3 で REQUIRED）",
                        registrationClientUri, read.String("registration_client_uri") ?? "（無い）");

                    r.VerifyEqual("registration_access_token が返る（§3 で REQUIRED）",
                        "True",
                        (read.String("registration_access_token")
                            == registrationAccessToken).ToString());

                    r.Verify("client_secret は返らない",
                        string.IsNullOrEmpty(read.String("client_secret")),
                        "返らない", string.IsNullOrEmpty(read.String("client_secret"))
                            ? "返らない" : "**返った**");

                    r.Note("**提示されたトークンを、そのまま返している** — "
                        + "**保管しているのはハッシュ**なので、**こうでなければ §3 の "
                        + "REQUIRED を満たせない。** **トークンは回さない**（§5 / A.1 は MAY）— "
                        + "**回すと、どちらが有効か取り違えた RP が、管理できなくなる。**");

                    r.Note("**`client_id_issued_at` は `GET` では返さない** — "
                        + "**保管していない**（§3.2.1 で任意）。**発行時の `201` だけが返す。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.10

        /// <summary>RT-307.10 PUT で全置換でき、置換が実際に効く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30710_PUTで全置換でき置換が実際に効く(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.10",
                    "`PUT` で登録を置き換えられ、**新しい値が実際に効く**",
                    "**`200` と新しい値が返るだけでは、効いたことにならない** — "
                    + "**古い `redirect_uri` が通り続けたら、置換できていない。**"
                    + "**全置換である**（§2.2 : 省いた項目は消える）ことも、ここで測る。",
                    "RFC 7592 §2.2 / RFC 6749 §3.1.2.3 / #307 の段階 2");

                r.Target("PUT registration_client_uri（全置換）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) redirect_uris = A、scope = openid email で登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid email\"}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string clientSecret = created.String("client_secret");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) redirect_uris = B、scope = openid に置き換える");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(clientId, "openid", UriB));

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)updated.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris が B になる", "True",
                        updated.ArrayContains("redirect_uris", UriB).ToString());

                    r.VerifyEqual("redirect_uris から A が消える", "False",
                        updated.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("scope が openid になる", "openid",
                        updated.String("scope") ?? "（無い）");

                    r.Step("(3) 新しい redirect_uri（B）で認可コードが取れる");

                    ClientRegistration withB = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        RedirectUri = UriB
                    };

                    AuthZResponse authzB = await Flows.AuthorizeCodeAsync(
                        client, withB, "openid email", "state-put", "nonce-put", UriB);

                    r.Verify("code が返る", !string.IsNullOrEmpty(authzB.Code),
                        "返る", string.IsNullOrEmpty(authzB.Code)
                            ? "**返らない（error=" + (authzB.Error ?? "なし") + "）**" : "返った");

                    r.Step("(4) 古い redirect_uri（A）は、もう通らない");

                    ClientRegistration withA = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        RedirectUri = UriA
                    };

                    AuthZResponse authzA = await Flows.AuthorizeCodeAsync(
                        client, withA, "openid", "state-old", "nonce-old", UriA);

                    r.Observe("error", authzA.Error ?? "（無い）");

                    r.Verify("code は返らない", string.IsNullOrEmpty(authzA.Code),
                        "返らない", string.IsNullOrEmpty(authzA.Code)
                            ? "返らない" : "**返った**");

                    r.Step("(5) 置換で外した scope（email）は、トークンに載らない");

                    JsonResponse exchanged = await Flows.ExchangeCodeAsync(
                        client, withB, authzB.Code, UriB);

                    string accessToken = exchanged.String("access_token");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: アクセス トークンが取れること"
                        + "（error=" + (exchanged.String("error") ?? "なし") + "）");

                    List<string> scopes = Jwt.Scopes(Jwt.Payload(accessToken));

                    r.Observe("トークンに載った scope", string.Join(" ", scopes));

                    r.VerifyEqual("置換で残した openid は載る", "True",
                        scopes.Contains("openid").ToString());

                    r.VerifyEqual("置換で外した email は載らない", "False",
                        scopes.Contains("email").ToString());

                    r.Note("**`scope` を省くと、絞りが消える**（**列が空 ＝ 絞らない**。段階 1 の決め）— "
                        + "**§2.2 の「省略は削除要求」に従うと、そうなる。**"
                        + "**`client_registration` だけは、明記しても断る**（自己昇格の禁止）。");

                    r.Note("**`redirect_uris` は省けない**（OIDC DCR 1.0 §2 で必須）ので、"
                        + "**うっかり全消しにはならない**（`RT-307.13` の (4) が、それを測る）。"
                        + "**`grant_types` / `response_types` を省くと、"
                        + "RFC 7591 §2 の既定（`authorization_code` / `code`）に戻る** ＝ **狭まる。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.11

        /// <summary>RT-307.11 DELETE できて、同じ利用者が登録し直せる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30711_DELETEできて登録し直せる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.11",
                    "`DELETE` で登録が消え、**既に出ているアクセス トークンも通らなくなり**、"
                    + "**同じ利用者が登録し直せる**",
                    "**消えたクライアントのトークンが期限まで通ると、払い下げの意味が無い**"
                    + "（RFC 7592 §2.3 : 削除したら、そのクライアントのトークンを無効にすべき）。"
                    + "**`VerifyAccessToken` の「クライアントがまだ在るか」の確認は、"
                    + "効いていなかった** — **`GetClientSecret` は未登録でも `\"\"` を返す**ので、"
                    + "**`!= null` が常に真**だった（**#307 の段階 2 で `Helper.HasClient` にした**）。"
                    + "**段階 1 〜 4 は 1 利用者 1 クライアントだった**ので、"
                    + "**消せないと登録し直せなかった** — **その確認も、ここで一緒に測る**"
                    + "（**段階 5-a-1 で上限は無くなった**）。",
                    "RFC 7592 §2.3 / §5 / #307 の段階 2");

                r.Target("DELETE registration_client_uri");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 登録して、そのクライアントのアクセス トークンを取る");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriA));

                    Assert.Equal(201, (int)created.StatusCode);

                    ClientRegistration registered = new ClientRegistration()
                    {
                        ClientId = created.String("client_id"),
                        ClientSecret = created.String("client_secret"),
                        RedirectUri = UriA
                    };

                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, registered, "openid email", "state-del", "nonce-del", UriA);

                    Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取れること");

                    JsonResponse exchanged = await Flows.ExchangeCodeAsync(
                        client, registered, authz.Code, UriA);

                    string accessToken = exchanged.String("access_token");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: アクセス トークンが取れること");

                    JsonResponse before = await client.UserInfoWithAuthorizationAsync(
                        "Bearer " + accessToken);

                    r.VerifyEqual("消す前は /userinfo が 200", "200",
                        ((int)before.StatusCode).ToString());

                    r.Step("(2) 消す");

                    JsonResponse deleted = await DynamicClientRegistration.DeleteAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 204（§2.3 の MUST）", "204",
                        ((int)deleted.StatusCode).ToString());

                    r.Verify("本体は空", string.IsNullOrEmpty(deleted.Body),
                        "空", string.IsNullOrEmpty(deleted.Body) ? "空" : "**空でない**");

                    r.Step("(3) 既に出ていたアクセス トークンが、もう通らない");

                    JsonResponse after = await client.UserInfoWithAuthorizationAsync(
                        "Bearer " + accessToken);

                    r.VerifyEqual("/userinfo は 401", "401", ((int)after.StatusCode).ToString());

                    r.Step("(4) 2 回目の GET は 401（払い下げたトークンは無効。§5）");

                    JsonResponse readAgain = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)readAgain.StatusCode).ToString());

                    r.Step("(5) 消えたクライアントでは、認可コードも取れない");

                    AuthZResponse authzAfter = await Flows.AuthorizeCodeAsync(
                        client, registered, "openid", "state-gone", "nonce-gone", UriA);

                    r.Verify("code は返らない", string.IsNullOrEmpty(authzAfter.Code),
                        "返らない", string.IsNullOrEmpty(authzAfter.Code)
                            ? "返らない（error=" + (authzAfter.Error ?? "なし") + "）" : "**返った**");

                    r.Step("(6) 同じ利用者が、登録し直せる");

                    JsonResponse again = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriB));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)again.StatusCode).ToString());

                    r.Note("**消すのは登録の行だけ** — **所有者（`Users`）の行は触らない。** "
                        + "**所有者は `Saml2OAuth2Data.OwnerUserId`（登録の行ごと）**なので、"
                        + "**行が消えれば結び付きも一緒に消える**"
                        + "（**管理画面の削除も同じ**）。 "
                        + "**同じ利用者が、何件でも登録できる**"
                        + "（**#307 の段階 5-a-1 で上限が無くなった**）。"
                        + "**同意は落とす**（`ConsentProvider.Revoke`）。");

                    r.Note("**段階 1 〜 4 は、所有者が `Users.ClientID`（利用者の行の 1 枠）だった** — "
                        + "**`DELETE` でそこを空にしようとして、`sql` で `500` になった**"
                        + "（**NOT NULL ＋ 一意索引 ＋ 外部キー。`mem` には制約が無く、出なかった**。"
                        + "**この (6) と `RT-307.12` の (6) が捕まえた**）。"
                        + "**段階 5-a-1 で、その列ごと落とした。**");

                    r.Note("**外部のリソース サーバが、自前で JWT を検証する場合は止まらない** — "
                        + "**鍵と `exp` だけで通るため**（`/revoke` と同じ限界）。"
                        + "**この IdP の検証を通る口（`/userinfo` ほか）では止まる。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.12

        /// <summary>RT-307.12 管理 API の守り（トークンが違えば 401）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30712_管理APIの守り(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.12",
                    "管理 API は、**`registration_access_token` 以外では叩けない**",
                    "**作る権限と、直す権限は別物である**（§2 : クライアントは "
                    + "`registration_access_token` を使うこと）。"
                    + "**段階 1 の専用 scope のアクセス トークンで管理まで出来てしまうと、"
                    + "「作った人」が「他の誰かの登録」を触れる形に近づく。**"
                    + "**知らない `client_id` も `401` にする** — "
                    + "**`404` と撃ち分けると、「在るが触れない」ことが外から分かる。**",
                    "RFC 7592 §2.1 / §5 / RFC 6750 §3.1 / #307 の段階 2");

                r.Target("GET registration_client_uri（トークンを変えて叩く）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriA));

                    Assert.Equal(201, (int)created.StatusCode);

                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) トークンを付けずに読む");

                    JsonResponse none = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, null);

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)none.StatusCode).ToString());

                    r.VerifyEqual("WWW-Authenticate が付く（RFC 6750 §3）", "True",
                        (none.Header("WWW-Authenticate") != null).ToString());

                    r.Step("(3) 偽のトークンで読む");

                    JsonResponse fake = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, "not-a-registration-access-token");

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)fake.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_token", "invalid_token",
                        fake.String("error") ?? "（無い）");

                    r.Step("(4) 段階 1 の専用 scope のアクセス トークンでは読めない");

                    JsonResponse withScopeToken = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, token);

                    r.VerifyEqual("HTTP の状態は 401", "401",
                        ((int)withScopeToken.StatusCode).ToString());

                    r.Step("(5) 知らない client_id は 401（404 ではない）");

                    string unknownUri = registrationClientUri.Substring(
                        0, registrationClientUri.LastIndexOf('/') + 1)
                        + Guid.NewGuid().ToString("N");

                    JsonResponse unknown = await DynamicClientRegistration.ReadAsync(
                        client, unknownUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)unknown.StatusCode).ToString());

                    r.Step("(6) 別の登録のトークンでは触れない");

                    //  **2 つ目は、そのまま作ってもよい**（**段階 5-a-1 で上限が無くなった**）。
                    //    **消してから作り直す形のままにしてある** —
                    //    **「消した後に作り直せる」ことも、この経路で一緒に通る。**
                    Assert.Equal(204, (int)(await DynamicClientRegistration.DeleteAsync(
                        client, registrationClientUri, registrationAccessToken)).StatusCode);

                    JsonResponse other = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriB));

                    Assert.Equal(201, (int)other.StatusCode);

                    JsonResponse crossed = await DynamicClientRegistration.ReadAsync(
                        client, other.String("registration_client_uri"), registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)crossed.StatusCode).ToString());

                    r.Note("**管理画面で作った登録・段階 1 で作った登録には、"
                        + "`registration_access_token` が無い** — "
                        + "**それらは、この口では触れない**（`401`）。"
                        + "**所有者は、管理画面で自分の 1 件を編集・削除できる。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.13

        /// <summary>RT-307.13 PUT の誤りは 400 で、登録は変わらない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30713_PUTの誤りは400で登録は変わらない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.13",
                    "`PUT` のメタデータの誤りは `400` で、**登録は変わらない**",
                    "**全置換の口である**ことが、そのまま危うさになる — "
                    + "**誤った要求が中途まで適用されると、動いていた登録が壊れる。**"
                    + "**`client_id` の一致**（§2.2 の MUST）と"
                    + "**`client_secret` を自分で決めさせない**（同）ことも、ここで測る。",
                    "RFC 7592 §2.2 / RFC 7591 §3.2.2 / #307 の段階 2");

                r.Target("PUT registration_client_uri（誤ったメタデータ）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) redirect_uris = A、scope = openid で登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],\"scope\":\"openid\"}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) client_id を入れない");

                    JsonResponse noClientId = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        "{\"redirect_uris\":[\"" + UriB + "\"]}");

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)noClientId.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata", "invalid_client_metadata",
                        noClientId.String("error") ?? "（無い）");

                    r.Step("(3) 別の client_id を入れる");

                    JsonResponse wrongClientId = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(
                            Guid.NewGuid().ToString("N"), "openid", UriB));

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)wrongClientId.StatusCode).ToString());

                    r.Step("(4) redirect_uris を入れない（§2.2 の「省略は削除」でも、必須は必須）");

                    JsonResponse noRedirectUris = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        "{\"client_id\":\"" + clientId + "\",\"scope\":\"openid\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)noRedirectUris.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_redirect_uri", "invalid_redirect_uri",
                        noRedirectUris.String("error") ?? "（無い）");

                    r.Step("(5) 違う client_secret を入れる");

                    JsonResponse wrongSecret = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        "{\"client_id\":\"" + clientId + "\","
                        + "\"client_secret\":\"not-the-current-secret\","
                        + "\"redirect_uris\":[\"" + UriB + "\"]}");

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)wrongSecret.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata", "invalid_client_metadata",
                        wrongSecret.String("error") ?? "（無い）");

                    r.Step("(6) 専用 scope を、自分に付けようとする");

                    JsonResponse selfGrant = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(
                            clientId, "openid " + DynamicClientRegistration.Scope, UriA));

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)selfGrant.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_client_metadata", "invalid_client_metadata",
                        selfGrant.String("error") ?? "（無い）");

                    r.Step("(7) どの誤りでも、登録は変わっていない");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)read.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris は A のまま", "True",
                        read.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("redirect_uris に B は入っていない", "False",
                        read.ArrayContains("redirect_uris", UriB).ToString());

                    r.VerifyEqual("scope は openid のまま", "openid",
                        read.String("scope") ?? "（無い）");

                    r.Note("**読み取り専用の 4 つ**（`registration_access_token` / "
                        + "`registration_client_uri` / `client_id_issued_at` / "
                        + "`client_secret_expires_at`）**は、入っていても無視する** — "
                        + "**§2.2 は「入れるな」と書くが、断ると "
                        + "「`GET` して直して返す」が成り立たない。**");
                });

                r.Done();
            }
        }

        #endregion


        #region RT-307.14

        /// <summary>RT-307.14 private_key_jwt で登録すると、その鍵で認証できる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30714_private_key_jwtで登録するとその鍵で認証できる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.14",
                    "token_endpoint_auth_method=private_key_jwt と jwks を登録すると、"
                    + "その鍵の client_assertion で認証でき、client_secret では認証できない",
                    "**段階 1・2 は、秘密ベースの 2 つしか登録できなかった**"
                    + "（`jwks` は断っていた）。**強い認証方法を使う配備では、"
                    + "API で作ったクライアントを、管理画面で直す手作業が残っていた。**"
                    + "**検証する側は #239 / #129 の段階 2 で実装済み**なので、"
                    + "**段階 3 で足したのは「登録を受けて列に入れる」ところだけ**である。"
                    + "**登録された方法は、認証でも効く** — "
                    + "**鍵を登録したクライアントは、秘密では通らない。**",
                    "RFC 7591 §2 / RFC 7523 §2.2 / RFC 7592 §3 / #307 の段階 3");

                r.Target("POST /register（jwks ＋ token_endpoint_auth_method）→ POST /token");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) jwks（RSA 1 本）と token_endpoint_auth_method=private_key_jwt で登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid email\","
                        + "\"token_endpoint_auth_method\":\"private_key_jwt\","
                        + "\"jwks\":{\"keys\":[" + JwsSigner.PublicRsaJwk(client) + "]}}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

                    string clientId = created.String("client_id");
                    string clientSecret = created.String("client_secret");

                    Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること");

                    r.VerifyEqual("応答の token_endpoint_auth_method は private_key_jwt",
                        "private_key_jwt", created.String("token_endpoint_auth_method") ?? "（無い）");

                    r.VerifyEqual("応答に jwks が返る（登録した鍵）", "True",
                        (created.IsJson && created.Json.TryGetProperty("jwks", out JsonElement _))
                            .ToString());

                    //  **一律発行である**（段階 3 の決定）。**秘密しか使えない口が在る**ため
                    //    （RFC 8628 のデバイス フローは `client_assertion` を読まない）。
                    r.VerifyEqual("client_secret も返る（方法に関わらず発行する）", "True",
                        (!string.IsNullOrEmpty(clientSecret)).ToString());

                    ClientRegistration reg = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        RedirectUri = UriA
                    };

                    r.Step("(2) 登録した鍵の client_assertion で、認可コードを交換する");

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid email", "state-pkj", "nonce-pkj", UriA);

                    Assert.False(string.IsNullOrEmpty(authz.Code),
                        "前提: 認可コードが取れること（error=" + (authz.Error ?? "なし") + "）");

                    JsonResponse byAssertion = await client.TokenAsync(
                        ClientRegistrationTests.WithClientAssertion(client, clientId,
                            new Dictionary<string, string>()
                            {
                                { "grant_type", "authorization_code" },
                                { "code", authz.Code },
                                { "redirect_uri", UriA }
                            }));

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)byAssertion.StatusCode).ToString());

                    r.Verify("access_token が返る", !string.IsNullOrEmpty(byAssertion.AccessToken),
                        "返る", string.IsNullOrEmpty(byAssertion.AccessToken)
                            ? "**返らない**（" + byAssertion.ToString() + "）" : "返った（値は伏せる）");

                    r.Step("(3)（対照）同じクライアントを client_secret で交換すると、通らない");

                    AuthZResponse again = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid email", "state-sec", "nonce-sec", UriA);

                    Assert.False(string.IsNullOrEmpty(again.Code),
                        "前提: 2 本目の認可コードが取れること");

                    JsonResponse bySecret = await Flows.ExchangeCodeAsync(
                        client, reg, again.Code, UriA);

                    r.VerifyEqual("HTTP の状態は 401", "401", ((int)bySecret.StatusCode).ToString());

                    r.VerifyEqual("エラーは invalid_client", "invalid_client",
                        bySecret.String("error") ?? "（無い）");

                    r.Note("**登録された方法でなければ通さない**（段階 3）。"
                        + "**以前は「登録されている資格のどれかで通る」**作りだったので、"
                        + "**鍵を登録しても、秘密でも入れた** ＝ **登録で求めた強さが効かなかった。**");

                    r.Note("**`client_secret_basic` と `client_secret_post` は区別しない** — "
                        + "**どちらで来たかを、この層は知らない**（口が同じ形に正規化して渡す）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.15

        /// <summary>RT-307.15 tls_client_auth で登録すると、その証明書で認証できる</summary>
        /// <param name="targetKey">core（-NetFxMtls のときは netfx も）</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **既定では net10.0 版だけを測る**（`MtlsTests` と同じ前提）。
        /// **net48 版（IIS Express）は、テスト用 CA の手当てが要る**ので、
        /// **`-NetFxMtls` を付けたときだけケースを作る。**
        /// **net48 版では、登録する DN を `KnownClients.MtlsSubjectDn` に固定する**（#460）—
        /// 証明書をその場で作れず、`SetupNetFxMtls.ps1 -Action Prepare` が作った証明書しか使えないため。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(MtlsTests.MtlsTargets), MemberType = typeof(MtlsTests))]
        public async Task RT30715_tls_client_authで登録するとその証明書で認証できる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                MtlsTests.SkipIfNoMtls(admin.Target);

                TestReport r = this.Report("RT-307.15",
                    "token_endpoint_auth_method=tls_client_auth と "
                    + "tls_client_auth_subject_dn を登録すると、その証明書で認証できる",
                    "**照合は `x509.Subject` との完全一致**である（RFC 8705 §2.1）。"
                    + "**検証する側は #226 で実装済み**で、**#305 の段階 4 で"
                    + "「登録が空なら通さない」まで入っている。**"
                    + "**段階 3 で足したのは、動的登録から DN を登録できるようにしたところだけ。**",
                    "RFC 8705 §2.1 / §2.1.2 / RFC 7591 §2 / #307 の段階 3");

                r.Target("POST /register（tls_client_auth_subject_dn）→ POST /token（証明書つき）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    //  **net48 版は、Prepare が作った固定の DN の証明書しか使えない**（#460）。
                    //  **net10.0 版は、実行ごとの DN の証明書をその場で作る。**
                    string dn = client.Target.Key == TestEnv.NetFxKey
                        ? KnownClients.MtlsSubjectDn
                        : "CN=mpas-e2e-rt307-" + Guid.NewGuid().ToString("N").Substring(0, 8);

                    r.Step("(1) tls_client_auth と Subject DN を登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid\","
                        + "\"token_endpoint_auth_method\":\"tls_client_auth\","
                        + "\"tls_client_auth_subject_dn\":\"" + dn + "\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

                    string clientId = created.String("client_id");

                    Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること");

                    r.VerifyEqual("応答の token_endpoint_auth_method は tls_client_auth",
                        "tls_client_auth", created.String("token_endpoint_auth_method") ?? "（無い）");

                    r.VerifyEqual("応答に tls_client_auth_subject_dn が返る",
                        dn, created.String("tls_client_auth_subject_dn") ?? "（無い）");

                    ClientRegistration reg = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = created.String("client_secret"),
                        RedirectUri = UriA
                    };

                    r.Step("(2) Subject が一致する証明書を添えて交換する（client_secret は送らない）");

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-mtls", "nonce-mtls", UriA);

                    Assert.False(string.IsNullOrEmpty(authz.Code),
                        "前提: 認可コードが取れること（error=" + (authz.Error ?? "なし") + "）");

                    JsonResponse matched;

                    using (X509Certificate2 cert = TestCertificate.ForTarget(client.Target, dn))
                    {
                        matched = await client.TokenWithCertificateAsync(
                            new Dictionary<string, string>()
                            {
                                { "grant_type", "authorization_code" },
                                { "code", authz.Code },
                                { "client_id", clientId },
                                { "redirect_uri", UriA }
                            }, cert);
                    }

                    r.Verify("access_token が返る", !string.IsNullOrEmpty(matched.AccessToken),
                        "返る", string.IsNullOrEmpty(matched.AccessToken)
                            ? "**返らない**（" + matched.ToString() + "）" : "返った（値は伏せる）");

                    r.Step("(3)（対照）Subject が違う証明書では、通らない");

                    AuthZResponse again = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-other", "nonce-other", UriA);

                    Assert.False(string.IsNullOrEmpty(again.Code),
                        "前提: 2 本目の認可コードが取れること");

                    JsonResponse other;

                    using (X509Certificate2 cert = TestCertificate.ForTarget(
                        client.Target, MtlsTests.OtherSubjectDn))
                    {
                        other = await client.TokenWithCertificateAsync(
                            new Dictionary<string, string>()
                            {
                                { "grant_type", "authorization_code" },
                                { "code", again.Code },
                                { "client_id", clientId },
                                { "redirect_uri", UriA }
                            }, cert);
                    }

                    r.Verify("access_token は返らない", string.IsNullOrEmpty(other.AccessToken),
                        "返らない", string.IsNullOrEmpty(other.AccessToken)
                            ? "返らない（HTTP " + (int)other.StatusCode
                                + " / error=" + (other.String("error") ?? "なし") + "）"
                            : "**返った**");

                    r.Note("**DN は 1 文字も違ってはならない**（`#263` の `redirect_uri` と同じ厳しさ）。"
                        + "**`tls_client_auth` を登録すると、RFC 8705 §3 の"
                        + "「証明書に縛られたアクセス トークン」も効く**（既存の振る舞い）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.16

        /// <summary>RT-307.16 方法と鍵の誤りは、登録の時点で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30716_方法と鍵の誤りは登録の時点で断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.16",
                    "認証できない登録は作らせない（材料が無い・鍵が多い・知らない方法・jwks_uri）",
                    "**黙って作ると、クライアントは「登録した方法で認証できる」と考えるが、"
                    + "永久に通らない。** **どれも「無視すると黙って弱くなる／壊れる」もの**なので、"
                    + "**登録の時点で断る**（RFC 7591 §3.2.2 : `invalid_client_metadata`）。",
                    "RFC 7591 §2 / §3.2.2 / RFC 7517 §5 / RFC 8705 §2.1.2 / #307 の段階 3");

                r.Target("POST /register（誤ったメタデータ）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    string head = "{\"redirect_uris\":[\"" + UriA + "\"],";
                    string rsaJwk = JwsSigner.PublicRsaJwk(client);

                    r.Step("(1) private_key_jwt なのに jwks が無い");

                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        head + "\"token_endpoint_auth_method\":\"private_key_jwt\"}",
                        "鍵が無ければ、その方法では認証できない");

                    r.Step("(2) tls_client_auth なのに tls_client_auth_subject_dn が無い");

                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        head + "\"token_endpoint_auth_method\":\"tls_client_auth\"}",
                        "DN が無ければ、照合する相手が無い");

                    r.Step("(3) 知らない token_endpoint_auth_method");

                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        head + "\"token_endpoint_auth_method\":\"client_secret_jwt\"}",
                        "広告していない方法（既知でない値は拒否する。#224 の段階 2 と同じ方針）");

                    r.Step("(4) jwks に RSA が 2 本");

                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        head + "\"jwks\":{\"keys\":[" + rsaJwk + "," + rsaJwk + "]}}",
                        "列は RSA 1 本しか持てない。先頭を採ると、もう一方の鍵で署名したときに失敗する");

                    r.Step("(5) jwks_uri（鍵を URL から引く）は、受け付けない");

                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        head + "\"jwks_uri\":\"https://rp.example/jwks.json\"}",
                        "クライアント認証の経路が同期なので、取得を差し込めない（別 Issue）");

                    //  **(6) device_code グラント × private_key_jwt は、断らなくなった**（#294）。
                    //    **RFC 8628 の口（/device_authz と /token）が client_assertion を受けるようにした**ので、
                    //    **その組み合わせでも認証できる**（`RT-294.77`）。

                    r.Note("**`jwks` と `jwks_uri` を同時に送ることも断る**"
                        + "（RFC 7591 §2 は、どちらか一方としている）。"
                        + "**ここでは `jwks_uri` を単独で送って断られることだけを測った。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.17

        /// <summary>RT-307.17 PUT で方法を省くと秘密に戻るが、鍵は消えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30717_PUTで方法を省くと秘密に戻るが鍵は消えない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.17",
                    "PUT で token_endpoint_auth_method を省くと秘密ベースに戻り、jwks は持ち越される",
                    "**`PUT` は全置換**（§2.2 : 省いた項目は「消す要求」）。"
                    + "**方法は、その規則どおり省略で消える** ＝ **秘密ベースに戻る。**"
                    + "**鍵と DN だけは持ち越す** — **管理画面から入れた鍵を、"
                    + "`PUT` で消してはならない**（段階 2 の「動的登録で設定できない列」と同じ考え方）。"
                    + "**方法を明記するなら、材料も毎回送ること**（材料が無ければ `400`）。",
                    "RFC 7592 §2.2 / §3 / #307 の段階 3");

                r.Target("POST /register → PUT（方法と jwks を省く）→ GET");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) private_key_jwt ＋ jwks で登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid\","
                        + "\"token_endpoint_auth_method\":\"private_key_jwt\","
                        + "\"jwks\":{\"keys\":[" + JwsSigner.PublicRsaJwk(client) + "]}}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string clientSecret = created.String("client_secret");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) 方法と jwks を省いて PUT する（redirect_uris と client_id だけ）");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(clientId, "openid", UriA));

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)updated.StatusCode).ToString());

                    r.VerifyEqual("token_endpoint_auth_method は client_secret_basic に戻る",
                        "client_secret_basic",
                        updated.String("token_endpoint_auth_method") ?? "（無い）");

                    r.VerifyEqual("jwks は残っている（省いても消さない）", "True",
                        (updated.IsJson && updated.Json.TryGetProperty("jwks", out JsonElement _))
                            .ToString());

                    r.Step("(3) GET で読み直しても、同じである");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("GET も client_secret_basic", "client_secret_basic",
                        read.String("token_endpoint_auth_method") ?? "（無い）");

                    r.VerifyEqual("GET でも jwks が返る", "True",
                        (read.IsJson && read.Json.TryGetProperty("jwks", out JsonElement _))
                            .ToString());

                    r.Step("(4) 秘密ベースに戻ったので、client_secret で交換できる");

                    ClientRegistration reg = new ClientRegistration()
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        RedirectUri = UriA
                    };

                    AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-back", "nonce-back", UriA);

                    Assert.False(string.IsNullOrEmpty(authz.Code),
                        "前提: 認可コードが取れること（error=" + (authz.Error ?? "なし") + "）");

                    JsonResponse exchanged = await Flows.ExchangeCodeAsync(
                        client, reg, authz.Code, UriA);

                    r.Verify("access_token が返る", !string.IsNullOrEmpty(exchanged.AccessToken),
                        "返る", string.IsNullOrEmpty(exchanged.AccessToken)
                            ? "**返らない**（" + exchanged.ToString() + "）" : "返った（値は伏せる）");

                    r.Note("**省略で方法が戻るのは、§2.2 のとおり**である。"
                        + "**ただし「方法だけ戻って、鍵が残る」状態になる** — "
                        + "**鍵は使われなくなるだけで、害は無い**"
                        + "（**認証に使えるのは、登録された方法だけ**）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.18

        /// <summary>RT-307.18 software_statement で登録でき、主張が本文に勝つ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30718_software_statementで登録でき主張が本文に勝つ(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.18",
                    "署名付きの `software_statement` で登録でき、**主張した値が本文（plain JSON）に勝つ**",
                    "**これが機能の要点である。** **ベンダは security に効く項目を statement で固定し**、"
                    + "**配置ごとに変わる項目は本文に書かせる。** "
                    + "**配置側が折り返し先を勝手な所に書き換えても、statement が上書きして効かない。** "
                    + "**201 が返るだけでは足りない** — **どちらの値で登録されたかを、"
                    + "実際の認可要求で確かめる。**",
                    "RFC 7591 §2.3（MUST take precedence）/ §3.1.1 / #307 の段階 4");

                r.Target("POST /register（本文は B、statement は A を主張する）");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 本文は redirect_uris = B、statement は A を主張する");

                    Dictionary<string, object> claims =
                        ClientRegistrationTests.StatementClaims();

                    claims.Add("redirect_uris", new string[] { UriA });

                    string statement = JwsSigner.SignRS256(client, claims);

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriB + "\"],"
                        + "\"scope\":\"openid\","
                        + "\"software_statement\":\"" + statement + "\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris は A（statement が勝つ）", "True",
                        created.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("redirect_uris に B は入らない", "False",
                        created.ArrayContains("redirect_uris", UriB).ToString());

                    r.Step("(2) statement だけに在る項目は、そのまま使われる");

                    r.VerifyEqual("software_id が入る",
                        ClientRegistrationTests.SoftwareId,
                        created.String("software_id") ?? "（無い）");

                    r.Step("(3) 本文だけに在る項目も、そのまま使われる");

                    r.VerifyEqual("scope は本文の値", "openid",
                        created.String("scope") ?? "（無い）");

                    r.Step("(4) software_statement 自身は、応答に出ない（保管しない）");

                    r.VerifyEqual("software_statement は返らない", "False",
                        (created.IsJson
                            && created.Json.TryGetProperty("software_statement", out JsonElement _))
                                .ToString());

                    r.Step("(5) 主張された折り返し先（A）で、実際に認可コードが取れる");

                    ClientRegistration reg = new ClientRegistration()
                    {
                        ClientId = created.String("client_id"),
                        ClientSecret = created.String("client_secret"),
                        RedirectUri = UriA
                    };

                    AuthZResponse allowed = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-ss", "nonce-ss", UriA);

                    r.Verify("A では認可コードが返る", !string.IsNullOrEmpty(allowed.Code),
                        "返る", string.IsNullOrEmpty(allowed.Code)
                            ? "**返らない**（error=" + (allowed.Error ?? "なし") + "）" : "返った");

                    r.Step("(6) 本文に書いた折り返し先（B）では、通らない");

                    AuthZResponse refused = await Flows.AuthorizeCodeAsync(
                        client, reg, "openid", "state-ss2", "nonce-ss2", UriB);

                    r.Verify("B では認可コードが返らない", string.IsNullOrEmpty(refused.Code),
                        "返らない", string.IsNullOrEmpty(refused.Code)
                            ? "返らなかった（error=" + (refused.Error ?? "なし") + "）"
                            : "**返ってしまった**");

                    r.Note("**食い違っても断らない。** **statement を採り、オペレーション ログに残す**"
                        + "（§2.3 が優先順位を MUST で定めているため）。"
                        + "**上書きされた項目の名前だけを残し、値は書かない。**");

                    r.Note("**statement は認可ではない。** "
                        + "**この登録でも、専用 scope のアクセス トークンは要る**"
                        + "（**statement はソフトウェアに同梱されて配布される ＝ 秘密ではない**）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.19

        /// <summary>RT-307.19 壊れた software_statement は 400 ＋ invalid_software_statement</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30719_壊れたsoftware_statementは400(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.19",
                    "壊れた `software_statement` は `400` ＋ `invalid_software_statement`",
                    "**「読めたが信頼していない」のと「壊れている」のを分ける**（§3.2.2 の 2 つのコード）。"
                    + "**黙って無視してはならない** — "
                    + "**クライアントは「主張した内容で登録された」と考える。**",
                    "RFC 7591 §2.3 / §3.2.2（invalid_software_statement）/ #307 の段階 4");

                r.Target("POST /register（statement を 5 通りに壊す）");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) JWT ではない値");

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        "eyJ.eyJ.sig", "invalid_software_statement",
                        "3 つに分かれていても、Base64URL の JSON でなければ読めない");

                    r.Step("(2) 署名が合わない（最後の 1 文字を変える）");

                    string signed = JwsSigner.SignRS256(
                        client, ClientRegistrationTests.StatementClaims());

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        ClientRegistrationTests.Tamper(signed), "invalid_software_statement",
                        "発行者の証明書で検証して落ちる");

                    r.Step("(3) iss が無い（§2.3 は必須）");

                    Dictionary<string, object> noIss =
                        ClientRegistrationTests.StatementClaims();

                    noIss.Remove("iss");

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        JwsSigner.SignRS256(client, noIss), "invalid_software_statement",
                        "iss が無いと、どの発行者の鍵で検証するかが決まらない");

                    r.Step("(4) exp が切れている");

                    Dictionary<string, object> expired =
                        ClientRegistrationTests.StatementClaims();

                    expired.Add("exp", DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60);

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        JwsSigner.SignRS256(client, expired), "invalid_software_statement",
                        "exp は任意だが、在るなら効かせる（切れた保証を使わせない）");

                    r.Step("(5) aud が、この認可サーバではない");

                    Dictionary<string, object> otherAud =
                        ClientRegistrationTests.StatementClaims();

                    otherAud.Add("aud", "https://other-as.example.com");

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        JwsSigner.SignRS256(client, otherAud), "invalid_software_statement",
                        "他の認可サーバ向けの statement を、ここで使い回させない");

                    r.Note("**`aud` の扱いは、仕様が定めていない。** "
                        + "**在るときだけ `IssuerId` と照合する**（無い statement は通る）。"
                        + "**在るのに見ないと、他の AS へ出した保証がそのまま通る。**");

                    r.Note("**`iat` / `nbf` は見ない**（段階 4 の決定）。"
                        + "**`exp` が在れば、それで足りる。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.20

        /// <summary>RT-307.20 知らない発行者は 400 ＋ unapproved_software_statement</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30720_知らない発行者は400(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.20",
                    "**知らない発行者**の `software_statement` は `400` ＋ `unapproved_software_statement`",
                    "**署名が正しいことと、信頼していることは別である。** "
                    + "**鍵は「発行者ごと」に設定で登録する** — "
                    + "**設定に無い `iss` は、署名が通る鍵で作られていても受けない。**",
                    "RFC 7591 §3.2.2（unapproved_software_statement）/ #307 の段階 4");

                r.Target("POST /register（iss だけを、設定に無い値にする）");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 同じ鍵で署名し、iss だけを設定に無い値にする");

                    Dictionary<string, object> claims =
                        ClientRegistrationTests.StatementClaims();

                    claims["iss"] = "https://unknown-vendor.example.com";

                    await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                        JwsSigner.SignRS256(client, claims), "unapproved_software_statement",
                        "署名は通る鍵だが、その iss を信頼していない");

                    r.Note("**信頼する発行者を 1 件も設定していない配備では、"
                        + "どの statement もこれになる**（**従来どおり**）。"
                        + "**段階 4 の設定を書いていない配備の振る舞いは、変わっていない。**");

                    r.Note("**認可の判定（401 / 403）が先である。** "
                        + "**認可されていない相手には、自分の statement が信頼されているかを教えない** — "
                        + "**信頼一覧の中身を、外から探らせないため。**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.21

        /// <summary>RT-307.21 PUT でも software_statement が効く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30721_PUTでもsoftware_statementが効く(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.21",
                    "`PUT`（RFC 7592）でも `software_statement` が効き、**省くと本文が通る**",
                    "**検査は `Validate` の 1 か所**なので、**`POST` と `PUT` で同じ判定になる。**"
                    + "**省いたときの振る舞いまで測る** — "
                    + "**statement を保管しない**決めの帰結であり、"
                    + "**`RequireSoftwareStatement` で閉じる穴**だからである。",
                    "RFC 7592 §2.2（全置換）/ RFC 7591 §2.3 / #307 の段階 4");

                r.Target("POST /register → PUT（statement 付き）→ PUT（statement なし）");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) statement（A を主張）で登録する");

                    Dictionary<string, object> claims =
                        ClientRegistrationTests.StatementClaims();

                    claims.Add("redirect_uris", new string[] { UriA });

                    string statement = JwsSigner.SignRS256(client, claims);

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid\","
                        + "\"software_statement\":\"" + statement + "\"}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) PUT の本文は B、statement は A を主張する → A のまま");

                    JsonResponse withStatement = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        "{\"client_id\":\"" + clientId + "\","
                        + "\"redirect_uris\":[\"" + UriB + "\"],"
                        + "\"scope\":\"openid\","
                        + "\"software_statement\":\"" + statement + "\"}");

                    r.VerifyEqual("HTTP の状態は 200", "200",
                        ((int)withStatement.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris は A のまま（statement が勝つ）", "True",
                        withStatement.ArrayContains("redirect_uris", UriA).ToString());

                    r.VerifyEqual("B にはならない", "False",
                        withStatement.ArrayContains("redirect_uris", UriB).ToString());

                    r.Step("(3) 壊れた statement を添えた PUT は 400（登録は変わらない）");

                    JsonResponse broken = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        "{\"client_id\":\"" + clientId + "\","
                        + "\"redirect_uris\":[\"" + UriB + "\"],"
                        + "\"software_statement\":\"" + ClientRegistrationTests.Tamper(statement)
                        + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)broken.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_software_statement",
                        "invalid_software_statement", broken.String("error") ?? "（無い）");

                    JsonResponse unchanged = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("登録は変わっていない（A のまま）", "True",
                        unchanged.ArrayContains("redirect_uris", UriA).ToString());

                    r.Step("(4) statement を省いた PUT は、本文が通る（全置換）");

                    JsonResponse withoutStatement = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(clientId, "openid", UriB));

                    r.VerifyEqual("HTTP の状態は 200", "200",
                        ((int)withoutStatement.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris は B になる", "True",
                        withoutStatement.ArrayContains("redirect_uris", UriB).ToString());

                    r.Note("**(4) は仕様どおりである**（RFC 7592 §2.2 は全置換で、"
                        + "**`software_statement` を省いた要求は「statement 無しの登録」**）。"
                        + "**statement を保管しない**決め（§3.2.1 で任意）の帰結でもある。");

                    r.Note("**閉じたい配備は `RequireSoftwareStatement` を true にする** — "
                        + "**`PUT` にも効く**ので、**statement を毎回添えないと `400`** になる。"
                        + "**この E2E は false の配備で測っている**"
                        + "（**true にすると既存の `RT-307.*` が全部落ちる**ため）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.22

        /// <summary>RT-307.22 client_credentials で登録でき、所有者はそのクライアントの所有者</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **利用者のパスワードを使わずに登録する**（#307 の段階 5-b）。
        ///
        /// **段階 1 〜 5-a は、所有者を AT の `sub` からしか引けなかった** —
        /// **ROPC（利用者のパスワード）を開けないと、動的登録が使えなかった。**
        ///
        /// **ここで測るのは「登録の表のクライアント」の側**である
        /// （**所有者は `OwnerUserId`**）。
        /// **構成ファイルの `owner` の側は `RT-307.23`。**
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30722_client_credentialsで登録でき所有者はクライアントの所有者(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                //  **動的登録と client_credentials の両方が開いている配備でしか測れない。**
                await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "client_credentials");
                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(admin);

                TestReport r = this.Report("RT-307.22",
                    "**`client_credentials` のトークンで登録でき**、"
                    + "**所有者は「認証したクライアントの所有者」になる**",
                    "**段階 1 〜 5-a は、所有者をトークンの `sub` からしか引けなかった** — "
                    + "**ROPC を開けないと動的登録が使えなかった**（利用者のパスワードが要る）。"
                    + "**CI / IaC から叩くのに、利用者のパスワードを置きたくない。**"
                    + "**段階 5-b で、利用者の居ないトークンも受ける** — "
                    + "**作る登録の所有者は、認証したクライアントの所有者**である。",
                    "RFC 6749 §4.4 / #307 の段階 5-b");

                r.Target("POST /token（client_credentials）→ POST /register");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                //  **使い捨ての利用者**（**ロールは `Admin`** — 管理画面を開くため）。
                string suffix = Guid.NewGuid().ToString("N").Substring(0, 8);
                string name = "e2e_rt30722_" + suffix;
                string renamedTo = "e2e_rt30722_r_" + suffix;

                await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "Admin");

                try
                {
                    string apiClientId = null;
                    string apiClientSecret = null;

                    using (IdPClient owner = this.Client(targetKey))
                    {
                        Assert.True(
                            await owner.TrySignInAsync(name, admin.Config.Get("TestUserPWD")),
                            "前提: 使い捨ての利用者でサインインできること");

                        r.Step("(1) 画面から、専用 scope を持つクライアントを登録する");

                        //  **動的登録では `client_registration` を配れない**
                        //    （`RT-307.4` の (7) が測っている）ので、**画面から**作る。
                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(owner,
                                new Dictionary<string, string>()
                                {
                                    { "Scopes", DynamicClientRegistration.Scope }
                                });

                        apiClientId = registered.ClientId;
                        apiClientSecret = registered.ClientSecret;

                        r.Verify("登録できる", !string.IsNullOrEmpty(apiClientId),
                            "登録できる", string.IsNullOrEmpty(apiClientId)
                                ? "**登録できない**" : apiClientId);

                        Assert.False(string.IsNullOrEmpty(apiClientId),
                            "前提: 画面からクライアントを登録できること");

                        r.VerifyEqual("この時点の一覧は 1 件", "1",
                            (await ManageClientRegistration.ListAsync(owner)).Count.ToString());

                        r.Step("(2) 所有者の利用者名を変える");

                        //  **これを挟まないと、新しい道を測れない**（実測で踏んだ）。
                        //    **登録の `ClientName` には所有者の利用者名が入る**（段階 5-a）ので、
                        //    **`client_credentials` の `sub`（＝ `ClientName`）から
                        //      利用者が引けてしまう** —
                        //    **「クライアントの所有者から引く」道を通らずに通ってしまう。**
                        //
                        //  **名前を変えると `ClientName` は古い名前のまま残る**
                        //    （**ラベルだから**。段階 5-a の決め）ので、
                        //    **`sub` では引けなくなり、`OwnerUserId` から引く道だけが残る。**
                        //
                        //  **「利用者名を変えても切れない」こと**（段階 5-a-1 の主張）
                        //    **を、正面から測ることにもなる。**
                        bool renamed = await ClientRegistrationTests.RenameUserAsync(
                            owner, renamedTo, admin.Config.Get("TestUserPWD"));

                        r.Verify("利用者名を変えられる", renamed,
                            "変えられる", renamed ? "変えた" : "**変えられない**");

                        Assert.True(renamed, "前提: 所有者の利用者名を変えられること");

                        r.Note("**この時点で、登録の `ClientName` は古い名前のまま**である"
                            + "（**ラベルだから**。段階 5-a）。"
                            + "**所有者の鍵は `OwnerUserId`**（`Users.Id`）なので、**切れない。**");
                    }

                    r.Step("(3) client_credentials で、専用 scope のトークンを取る");

                    JsonResponse token = await DynamicClientRegistration.ClientCredentialsTokenAsync(
                        admin, apiClientId, apiClientSecret);

                    string accessToken = token.String("access_token");

                    r.Verify("access_token が返る", !string.IsNullOrEmpty(accessToken),
                        "返る", string.IsNullOrEmpty(accessToken)
                            ? "**返らない**（error=" + (token.String("error") ?? "なし") + "）"
                            : "返った（値は出さない）");

                    r.VerifyEqual("scope は専用 scope 1 本",
                        DynamicClientRegistration.Scope, token.String("scope") ?? "（無い）");

                    r.Note("**他の scope と混ぜない** — **ROPC の経路と同じ規則**である"
                        + "（段階 1）。**期限も `DcrAccessTokenExpireTimeSpanFromSeconds`** に絞る。");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: client_credentials でトークンが取れること");

                    r.Step("(4) そのトークンで登録できる");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        admin, endpoint, accessToken,
                        DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)res.StatusCode).ToString());

                    string newClientId = res.String("client_id");

                    r.Verify("client_id が返る", !string.IsNullOrEmpty(newClientId),
                        "返る", string.IsNullOrEmpty(newClientId) ? "**返らない**" : newClientId);

                    r.Step("(5) 所有者は、認証したクライアントの所有者である");

                    using (IdPClient owner = this.Client(targetKey))
                    {
                        //  **新しい名前で入る**（**名前を変えた後**である）。
                        Assert.True(
                            await owner.TrySignInAsync(
                                renamedTo, admin.Config.Get("TestUserPWD")),
                            "前提: 名前を変えた利用者でサインインできること");

                        List<string> listed = await ManageClientRegistration.ListAsync(owner);

                        r.VerifyEqual("その人の一覧は 2 件になる", "2", listed.Count.ToString());

                        r.Verify("動的登録で作った 1 件が、その人の一覧に出る",
                            listed.Contains(newClientId),
                            "出る", listed.Contains(newClientId) ? "出た" : "**出ない**");
                    }

                    r.Note("**所有者が決まるのは、認証したクライアントが所有者を持っているから**である。"
                        + "**構成ファイル発のクライアントは `owner` 属性**で持つ（`RT-307.23`）。"
                        + "**所有者を持たないクライアントでは断る**（`RT-307.24`）。");

                    r.Done();
                }
                finally
                {
                    //  **利用者を消すと、その人の登録は全部消える**
                    //    （`OwnerUserId` → `Users.Id` の `ON DELETE CASCADE`。段階 5-a-1）。
                    //  **名前を変えているので、両方を試す**（**落ちた回の後始末**）。
                    await UsersAdmin.DeleteByUserNameAsync(admin, renamedTo);
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }
            }
        }

        #endregion

        #region RT-307.23

        /// <summary>RT-307.23 構成ファイルの owner から、所有者が決まる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **構成ファイル発のクライアントは、`owner` 属性（利用者名）で所有者を持つ**
        /// （#307 の段階 5-b）。
        ///
        /// **`test.ps1` が渡すのは net10.0 版にだけ**である —
        /// **net10.0 は設定を「節」として読む**のでクライアントを 1 件ずつ足せるが、
        /// **net48 は 1 本の JSON 文字列**で、**足すと雛形のクライアントを全て置き換えてしまう。**
        /// **net48 では Skip する**（`RT-307.15` と同じ作法）。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30723_構成ファイルのownerから所有者が決まる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                //  **動的登録と client_credentials の両方が開いている配備でしか測れない。**
                await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "client_credentials");
                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(admin);

                string clientId = ClientRegistrationTests.DcrCcClientId(targetKey);
                string clientSecret = ClientRegistrationTests.DcrCcClientSecret(targetKey);
                string ownerName = ClientRegistrationTests.DcrCcOwner(targetKey);

                Skip.If(string.IsNullOrEmpty(clientId)
                    || string.IsNullOrEmpty(clientSecret)
                    || string.IsNullOrEmpty(ownerName),
                    "この対象には、構成ファイル発の動的登録クライアントを渡していません"
                    + "（test.ps1 は net10.0 版にだけ渡す。#307 の段階 5-b）。");

                TestReport r = this.Report("RT-307.23",
                    "**構成ファイルの `owner`（利用者名）から、登録の所有者が決まる**",
                    "**構成ファイル発のクライアントは、利用者の行と結び付いていない** — "
                    + "**配備全体のもの**である。**`owner` を 1 属性足して、持ち主を書けるようにした**"
                    + "（#307 の段階 5-b）。**`client_credentials` で叩いたときの所有者**になる。"
                    + "**名前で持つ**のは**設定ファイルは人が書く物**だからで、"
                    + "**利用者名を変えたら設定も直す**必要がある"
                    + "（**登録の表の側は `Users.Id` なので切れない**）。",
                    "#307 の段階 5-b / Helper.GetOwnerUserId");

                r.Target("POST /token（client_credentials。構成ファイル発）→ POST /register");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                r.Step("(1) `owner` に書かれた利用者を作る");

                //  **設定に書いた名前の利用者を、ここで作る**
                //    （**種データの利用者を使わない** — **他のケースと登録を奪い合わないため**）。
                //    **ロールは `Admin`**（所有者の一覧を画面で見るため）。
                await UsersAdmin.DeleteByUserNameAsync(admin, ownerName);
                await UsersAdmin.CreateAsync(admin, ownerName, ownerName + "@example.com", "Admin");

                try
                {
                    r.Step("(2) client_credentials で、専用 scope のトークンを取る");

                    JsonResponse token = await DynamicClientRegistration.ClientCredentialsTokenAsync(
                        admin, clientId, clientSecret);

                    string accessToken = token.String("access_token");

                    r.Verify("access_token が返る", !string.IsNullOrEmpty(accessToken),
                        "返る", string.IsNullOrEmpty(accessToken)
                            ? "**返らない**（error=" + (token.String("error") ?? "なし") + "）"
                            : "返った（値は出さない）");

                    r.VerifyEqual("scope は専用 scope 1 本",
                        DynamicClientRegistration.Scope, token.String("scope") ?? "（無い）");

                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: client_credentials でトークンが取れること");

                    r.Step("(3) 登録できる");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        admin, endpoint, accessToken,
                        DynamicClientRegistration.Metadata(UriA));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)res.StatusCode).ToString());

                    string newClientId = res.String("client_id");

                    r.Step("(4) 所有者は、`owner` に書かれた利用者である");

                    using (IdPClient owner = this.Client(targetKey))
                    {
                        Assert.True(
                            await owner.TrySignInAsync(ownerName, admin.Config.Get("TestUserPWD")),
                            "前提: owner の利用者でサインインできること");

                        List<string> listed = await ManageClientRegistration.ListAsync(owner);

                        r.Verify("その人の一覧に出る", listed.Contains(newClientId),
                            "出る", listed.Contains(newClientId)
                                ? "出た（" + listed.Count + " 件）" : "**出ない**");
                    }

                    r.Note("**`ClientName` は所有者の利用者名**である（従来どおり）。"
                        + "**`client_name` を要求に書いても無視する**（RFC 7591 §3.2.1 が認めている）。");

                    r.Done();
                }
                finally
                {
                    //  **利用者を消すと、その人の登録も消える**（cascade）。
                    await UsersAdmin.DeleteByUserNameAsync(admin, ownerName);
                }
            }
        }

        #endregion

        #region RT-307.24

        /// <summary>RT-307.24 所有者の決まらないクライアントでは断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **`owner` を書いていない構成ファイルのクライアント**は、
        /// **配備全体のもの**であって、**1 人の持ち物ではない**（#307 の段階 5-b）。
        /// **その登録を誰のものにもできない**ので、**断る。**
        ///
        /// **`403` である**（**トークンは正しい**）。
        /// **`401` にすると「取り直せ」と読めて誤誘導**になる。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30724_所有者の決まらないクライアントでは断る(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                //  **動的登録と client_credentials の両方が開いている配備でしか測れない。**
                await Flows.SkipIfGrantTypeNotSupportedAsync(client, "client_credentials");
                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(client);

                string clientId = ClientRegistrationTests.DcrCcNoOwnerClientId(targetKey);
                string clientSecret = ClientRegistrationTests.DcrCcNoOwnerSecret(targetKey);

                Skip.If(string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret),
                    "この対象には、所有者の無い動的登録クライアントを渡していません"
                    + "（test.ps1 は net10.0 版にだけ渡す。#307 の段階 5-b）。");

                TestReport r = this.Report("RT-307.24",
                    "**所有者の決まらないクライアントでは、登録を断る**（`403` ＋ `access_denied`）",
                    "**`client_credentials` のトークンには利用者が居ない**ので、"
                    + "**所有者は認証したクライアントから引く**（#307 の段階 5-b）。"
                    + "**引けないことがある** — **`owner` を書いていない構成ファイルのクライアント**"
                    + "（配備全体のもの）、**`owner` の利用者が居ない**（設定の誤り）、"
                    + "**所有者の無い登録**（種データ）。"
                    + "**そのときは断る** — **誰のものでもない登録を作らない。**",
                    "#307 の段階 5-b / ClientRegistrationProvider.Register");

                r.Target("POST /register（所有者の無いクライアントのトークン）");

                r.Step("(1) client_credentials で、専用 scope のトークンを取る");

                JsonResponse token = await DynamicClientRegistration.ClientCredentialsTokenAsync(
                    client, clientId, clientSecret);

                string accessToken = token.String("access_token");

                r.Verify("トークンそのものは取れる", !string.IsNullOrEmpty(accessToken),
                    "取れる", string.IsNullOrEmpty(accessToken)
                        ? "**取れない**（error=" + (token.String("error") ?? "なし") + "）"
                        : "取れた（値は出さない）");

                r.Note("**トークンの発行は通る** — **`scope` は登録に明記してある。**"
                    + "**止まるのは `/register` の側**で、**所有者が決まらないため**である。");

                Assert.False(string.IsNullOrEmpty(accessToken),
                    "前提: client_credentials でトークンが取れること");

                r.Step("(2) 登録は断られる");

                JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                    client, endpoint, accessToken,
                    DynamicClientRegistration.Metadata(UriA));

                r.VerifyEqual("HTTP の状態は 403", "403", ((int)res.StatusCode).ToString());

                r.VerifyEqual("error は access_denied",
                    "access_denied", res.String("error") ?? "（無い）");

                r.Verify("client_id は返らない",
                    string.IsNullOrEmpty(res.String("client_id")),
                    "返らない", string.IsNullOrEmpty(res.String("client_id"))
                        ? "返らない" : "**返った**");

                r.Note("**`401` ではない** — **トークンは正しい。**"
                    + "**`401` にすると「取り直せ」と読めて、同じ失敗を繰り返させる。**");

                r.Done();
            }
        }

        #endregion

        #region RT-307.25

        /// <summary>RT-307.25 発行者に許した範囲の外は、断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **発行者ごとの上限**（`allowed_scope` / `allowed_grant_types`。#307 の段階 6）。
        ///
        /// **絞るのは「受け入れる側」の決め**である。
        /// **ベンダが自分で絞る分は statement の中身に書けば済む**（段階 4）ので、
        /// **実際に登録に入るのは 2 つの積**になる。
        ///
        /// **本文（plain JSON）由来の値も上限に収める** —
        /// **statement に書かれていなければ本文の値が登録の値になる**ためである。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30725_発行者に許した範囲の外は断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                ClientRegistrationTests.SkipIfNoSoftwareStatement();
                ClientRegistrationTests.SkipIfNoAllowedScope();

                TestReport r = this.Report("RT-307.25",
                    "**発行者に許した範囲の外**を主張した `software_statement` は、"
                    + "**`unapproved_software_statement` で断る**",
                    "**段階 4 では「信じるか、信じないか」の 2 択**だった — "
                    + "**信頼した発行者は、何でも主張できた。**"
                    + "**提携の範囲を技術的な上限として持てないと、無人の自動登録を許せない**"
                    + "（**人が審査しない道**である）。"
                    + "**発行者の鍵が漏れたときの被害を囲む**意味もある。",
                    "RFC 7591 §3.2.2 / #307 の段階 6");

                r.Target("POST registration_endpoint（上限の外を主張する statement）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 範囲内の scope は通る");

                    Dictionary<string, object> inside =
                        ClientRegistrationTests.StatementClaims();

                    inside["scope"] = "openid email";
                    inside["redirect_uris"] = new string[] { UriA };

                    JsonResponse ok = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"software_statement\":\""
                        + JwsSigner.SignRS256(client, inside) + "\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)ok.StatusCode).ToString());

                    r.VerifyEqual("登録された scope は、主張したもの",
                        "openid email", ok.String("scope") ?? "（無い）");

                    r.Step("(2) 範囲の外の scope を主張すると、断られる");

                    //  **この配備が許していない scope**（`test.ps1` の `allowed_scope` の外）。
                    //    **`scopes_supported` には在る値**を使う — **「知らない scope」ではなく、
                    //    「この発行者には許していない scope」であることを測る。**
                    string outsideScope = ClientRegistrationTests.ScopeOutsideAllowed();

                    Dictionary<string, object> outside =
                        ClientRegistrationTests.StatementClaims();

                    outside["scope"] = "openid " + outsideScope;
                    outside["redirect_uris"] = new string[] { UriA };

                    JsonResponse denied = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"software_statement\":\""
                        + JwsSigner.SignRS256(client, outside) + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)denied.StatusCode).ToString());

                    r.VerifyEqual("error は unapproved_software_statement",
                        "unapproved_software_statement", denied.String("error") ?? "（無い）");

                    r.Observe("error_description", denied.String("error_description") ?? "（無い）");

                    r.Note("**黙って狭めない。** **断る** — "
                        + "**主張が通ったのか削られたのかが、要求した側に分からなくなる**ためである。");

                    r.Step("(3) 本文（plain JSON）に書いても、同じく断られる");

                    //  **statement に scope が無ければ、本文の値が登録の値になる**（段階 4）。
                    //    **だから本文由来の値も上限に収める** —
                    //    **その発行者の保証で作られる登録、全体の上限**である。
                    Dictionary<string, object> silent =
                        ClientRegistrationTests.StatementClaims();

                    silent["redirect_uris"] = new string[] { UriA };

                    JsonResponse body = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"scope\":\"openid " + outsideScope + "\","
                        + "\"software_statement\":\""
                        + JwsSigner.SignRS256(client, silent) + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400",
                        ((int)body.StatusCode).ToString());

                    r.VerifyEqual("error は unapproved_software_statement",
                        "unapproved_software_statement", body.String("error") ?? "（無い）");

                    r.Note("**statement を付けない要求には、この上限は効かない** — "
                        + "**発行者が決まらない**ためである（**`RequireSoftwareStatement` で"
                        + "statement を必須にすれば、その穴も閉じる**。段階 4）。");

                    r.Step("(4) PUT（RFC 7592）でも効く");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        DynamicClientRegistration.Metadata(UriA));

                    Assert.Equal(201, (int)created.StatusCode);

                    Dictionary<string, object> forPut =
                        ClientRegistrationTests.StatementClaims();

                    forPut["scope"] = "openid " + outsideScope;
                    forPut["redirect_uris"] = new string[] { UriA };

                    JsonResponse put = await DynamicClientRegistration.UpdateAsync(
                        client, created.String("registration_client_uri"),
                        created.String("registration_access_token"),
                        "{\"client_id\":\"" + created.String("client_id") + "\","
                        + "\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"software_statement\":\""
                        + JwsSigner.SignRS256(client, forPut) + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)put.StatusCode).ToString());

                    r.VerifyEqual("error は unapproved_software_statement",
                        "unapproved_software_statement", put.String("error") ?? "（無い）");

                    r.Note("**検査は `Validate` の 1 か所**なので、"
                        + "**`POST` と `PUT` で同じ判定**になる（段階 4 と同じ作り）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.26

        /// <summary>RT-307.26 発行者の鍵を入れ替える間、新旧のどちらでも通る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **発行者の証明書を n 本持てる**（`cer_file_path` を空白区切り。#307 の段階 6）。
        ///
        /// **段階 4 では 1 本だけ**だった — **発行者が鍵を替えると、
        /// 替えた瞬間に古い statement が通らなくなる**（**出荷済みのソフトが登録できない**）。
        ///
        /// **`test.ps1` は 2 本渡す**（`SpRp_RsaPfxFilePath` の対 ＋ `RsaPfxFilePath` の対）。
        /// **どちらで署名しても通り、どちらでもない鍵では通らない**ことを測る。
        ///
        /// **鍵はテスト用の寄せ集め**である（**「発行者の鍵」として作った物ではない**） —
        /// **要るのは「RSA 2048 の鍵が 2 つ」と「登録されていない 3 つ目」**だけで、
        /// **配備側（`C:/root/files/resource/X509`）に配られているものから選んである。**
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30726_発行者の鍵を入れ替える間は新旧どちらでも通る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                ClientRegistrationTests.SkipIfNoSoftwareStatement();
                ClientRegistrationTests.SkipIfNoRollover();

                TestReport r = this.Report("RT-307.26",
                    "**発行者の鍵を入れ替える間、新旧のどちらで署名された "
                    + "`software_statement` でも登録できる**",
                    "**段階 4 は証明書を 1 本しか持てなかった** — "
                    + "**発行者が鍵を替えると、出荷済みのソフトが一斉に登録できなくなる。**"
                    + "**入れ替えには、新旧が並ぶ期間が要る**（**鍵のロールオーバー**）。"
                    + "**どちらでもない鍵は通らない**ことも、併せて測る。",
                    "#307 の段階 6 / SoftwareStatementIssuer.CerFilePaths");

                r.Target("POST registration_endpoint（1 本目 / 2 本目 / どちらでもない鍵で署名）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 1 本目の鍵で署名した statement は通る");

                    JsonResponse first = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"software_statement\":\""
                        + JwsSigner.SignRS256(client,
                            ClientRegistrationTests.StatementClaims(UriA)) + "\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)first.StatusCode).ToString());

                    r.Step("(2) 2 本目の鍵で署名した statement も通る");

                    //  **入れ替えの間**（新旧が並んでいる状態）**を作っている。**
                    JsonResponse second = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"software_statement\":\""
                        + JwsSigner.SignRS256(client,
                            ClientRegistrationTests.StatementClaims(UriB),
                            "RsaPfxFilePath", "RsaPfxPassword") + "\"}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)second.StatusCode).ToString());

                    r.VerifyEqual("主張した折り返し先が入る", "True",
                        second.ArrayContains("redirect_uris", UriB).ToString());

                    r.Note("**試す順は、書いた順**である。"
                        + "**1 本目以外で通ったときは、ログに残す** — "
                        + "**運用者が「古い鍵をいつ消せるか」を判断する材料**になる。");

                    r.Step("(3) どちらでもない鍵で署名した statement は通らない");

                    //  **発行者として登録されていない鍵**で署名する
                    //    （`SpRp_ClientCertPfxFilePath`。**mTLS のクライアント証明書の鍵**）。
                    //    **その `.cer` は発行者の一覧に無い**ので、**どの鍵でも検証できない。**
                    JsonResponse other = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"software_statement\":\""
                        + JwsSigner.SignRS256(client,
                            ClientRegistrationTests.StatementClaims(UriA),
                            "SpRp_ClientCertPfxFilePath", "SpRp_ClientCertPfxPassword") + "\"}");

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)other.StatusCode).ToString());

                    r.VerifyEqual("error は invalid_software_statement",
                        "invalid_software_statement", other.String("error") ?? "（無い）");

                    r.Note("**`iss` は合っていて、署名だけが合わない**ので "
                        + "**`invalid_software_statement`** である"
                        + "（**知らない発行者なら `unapproved_software_statement`**。`RT-307.20`）。");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-307.27

        /// <summary>RT-307.27 動的登録で作り・読み・直し・消した後も、登録の行が正しい</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **応答ではなく、保存された行を確かめる**（管理画面の一覧と編集の画面で読む）。
        /// **応答が正しくても、行が壊れていれば後から効く** — **所有者が消えれば、
        /// 一覧から外れ、所有者を消しても登録が残る。**
        ///
        /// | | 確かめること |
        /// |---|---|
        /// | **作る**（`POST`） | **所有者の一覧に出る**（`OwnerUserId` が書かれた） |
        /// | **直す**（`PUT`） | **要求の列は置き換わり、それ以外は持ち越される** — **所有者**と、**画面から入れた列**（`WebOrigins`）。**`PostLogoutRedirectUri` は #426 で動的登録が持つ列になった**ので、**省いた `PUT` で消える**（RFC 7592 §2.2） |
        /// | **読む**（`GET`） | **直した値が返る** |
        /// | **消す**（`DELETE`） | **一覧から消え、`GET` は `401`** |
        /// | **所有者を消す** | **`PUT` した登録も一緒に消える**（**所有者が保たれているから**、cascade が効く） |
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30727_動的登録のCRUDの後も登録の行が正しい(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.27",
                    "動的登録で作り・読み・直し・消した後も、**保存された登録の行が正しい**",
                    "**`PUT` は全置換**だが、**置き換えるのは動的登録が持つ列だけ**である — "
                    + "**所有者（`OwnerUserId`）や、管理画面から入れた列は持ち越す。** "
                    + "**応答だけを見ても分からない**（所有者は応答に出ない）ので、"
                    + "**所有者の一覧と編集の画面から、行そのものを読む。**",
                    "RFC 7591 §3.1 / RFC 7592 §2.1〜§2.3 / #307 の段階 2・5-a / #294");

                r.Target("POST /register → 画面で編集 → PUT / GET / DELETE registration_client_uri");

                const string postLogout = "https://localhost:44300/e2e/rt307/signed-out";
                const string webOrigin = "https://localhost:44300";

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 作る : redirect_uris = A、scope = openid email で登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"scope\":\"openid email\"}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    bool listedAfterCreate =
                        (await ManageClientRegistration.ListAsync(client)).Contains(clientId);

                    r.Verify("所有者の一覧に出る", listedAfterCreate,
                        "出る", listedAfterCreate ? "出た" : "**出ない**");

                    string edit = await ManageClientRegistration.OpenEditAsync(client, clientId);

                    r.VerifyEqual("行の redirect_uri は A", UriA,
                        Html.FieldValue(edit, "RedirectUriCode") ?? "（無い）");

                    r.VerifyEqual("行の scope は openid email", "openid email",
                        Html.FieldValue(edit, "Scopes") ?? "（無い）");

                    r.Step("(2) 動的登録では設定できない列を、管理画面から入れる");

                    Dictionary<string, string> form = ManageClientRegistration.Harvest(edit);
                    form["PostLogoutRedirectUri"] = postLogout;
                    form["WebOrigins"] = webOrigin;

                    await ManageClientRegistration.PostAsync(client, form, "submit.Add");

                    string edited = await ManageClientRegistration.OpenEditAsync(client, clientId);

                    Assert.True(Html.FieldValue(edited, "PostLogoutRedirectUri") == postLogout,
                        "前提: 管理画面から post_logout_redirect_uri を入れられること");

                    r.Step("(3) 直す : redirect_uris = B、scope = openid に置き換える");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(clientId, "openid", UriB));

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)updated.StatusCode).ToString());

                    bool listedAfterUpdate =
                        (await ManageClientRegistration.ListAsync(client)).Contains(clientId);

                    r.Verify("所有者の一覧に、まだ出る（所有者が保たれている）", listedAfterUpdate,
                        "出る", listedAfterUpdate ? "出た" : "**出ない（所有者が消えた）**");

                    string after = await ManageClientRegistration.OpenEditAsync(client, clientId);

                    r.VerifyEqual("行の redirect_uri は B（置き換わる）", UriB,
                        Html.FieldValue(after, "RedirectUriCode") ?? "（無い）");

                    r.VerifyEqual("行の scope は openid（置き換わる）", "openid",
                        Html.FieldValue(after, "Scopes") ?? "（無い）");

                    //  **#426 で、`post_logout_redirect_uris` は動的登録が持つ列になった**（OIDC RP-Initiated Logout 1.0 §3.1）。
                    //    **`PUT` は全置換なので、省けば消える**（RFC 7592 §2.2 の MUST）。**以前は「画面から入れた列」として残ることを見ていた。**
                    r.VerifyEqual("行の post_logout_redirect_uri は消える（#426 で動的登録が持つ列になった。省いた PUT は消す）", "",
                        Html.FieldValue(after, "PostLogoutRedirectUri") ?? "");

                    r.VerifyEqual("行の web_origins は残る（画面から入れた列）", webOrigin,
                        Html.FieldValue(after, "WebOrigins") ?? "（無い）");

                    r.Note("**`PUT` は、現行の行を土台にして、動的登録が持つ列だけを置き換える。** "
                        + "**要求の値を土台にしていた頃は、持ち越しを書き忘れた列が消えていた** — "
                        + "**所有者（`OwnerUserId`）がそれで、一覧から外れ、所有者を消しても登録が残った。**");

                    r.Step("(4) 読む : 直した値が返る");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)read.StatusCode).ToString());

                    r.VerifyEqual("redirect_uris は B", "True",
                        read.ArrayContains("redirect_uris", UriB).ToString());

                    r.VerifyEqual("scope は openid", "openid", read.String("scope") ?? "（無い）");

                    r.Step("(5) 消す : 一覧から消え、もう読めない");

                    JsonResponse deleted = await DynamicClientRegistration.DeleteAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 204", "204", ((int)deleted.StatusCode).ToString());

                    bool listedAfterDelete =
                        (await ManageClientRegistration.ListAsync(client)).Contains(clientId);

                    r.Verify("所有者の一覧から消える", !listedAfterDelete,
                        "消える", listedAfterDelete ? "**残っている**" : "消えた");

                    JsonResponse gone = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("もう読めない（401）", "401", ((int)gone.StatusCode).ToString());

                    r.Step("(6) 直した登録は、所有者を消すと一緒に消える");

                    JsonResponse other = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata(UriA));

                    Assert.Equal(201, (int)other.StatusCode);

                    string otherUri = other.String("registration_client_uri");
                    string otherToken = other.String("registration_access_token");

                    JsonResponse otherUpdated = await DynamicClientRegistration.UpdateAsync(
                        client, otherUri, otherToken,
                        DynamicClientRegistration.UpdateMetadata(
                            other.String("client_id"), "openid", UriB));

                    Assert.Equal(200, (int)otherUpdated.StatusCode);

                    //  **`WithDcrAsync` の後始末でも同じ利用者を消す**（二重になるが、無害）。
                    await UsersAdmin.DeleteByUserNameAsync(admin, ctx.OwnerName);

                    JsonResponse otherGone = await DynamicClientRegistration.ReadAsync(
                        client, otherUri, otherToken);

                    r.VerifyEqual("所有者を消すと、もう読めない（401）", "401",
                        ((int)otherGone.StatusCode).ToString());

                    r.Note("**所有者が `PUT` で消えていると、ここで `200` が返る** — "
                        + "**所有者で消す仕掛け**（DB は `OwnerUserId` → `Users.Id` の `ON DELETE CASCADE`、"
                        + "`mem` は `CmnUserStore` の削除）が、**空の所有者には効かない**ためである。");
                },

                //  **所有者を Admin にする** — **一覧と編集の画面は Admin 以上**を要る。
                "Admin");

                r.Done();
            }
        }

        #endregion

        #region RT-307.28

        /// <summary>RT-307.28 管理画面で保存しても、画面に出ない列（EC の鍵）は残る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **管理画面の保存も、行を丸ごと書き換える**（`Saml2OAuth2DataProvider.Update`）。
        /// **画面のフォームに欄が無い列は、呼ぶ側が現行の行から持ち越す必要がある** —
        /// **`RT-307.27` の `PUT` と同じ形**である。
        ///
        /// **EC の公開鍵（`JwkECDsaPublickey`）は、画面に欄が無い**
        /// （**入るのは動的登録の `jwks` か、構成ファイル**）。
        /// **持ち越していなかったので、画面で保存するたびに消えていた。**
        ///
        /// **保存の後で、管理 API（`GET`）から読み直して確かめる。**
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30728_管理画面で保存しても画面に出ない列は残る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.28",
                    "管理画面で保存しても、**画面に出ない列（EC の公開鍵）は残る**",
                    "**画面の保存は行を丸ごと書き換える**ので、"
                    + "**フォームに欄の無い列は、現行の行から持ち越さないと消える。** "
                    + "**EC の鍵は画面に欄が無い**（動的登録の `jwks` か構成ファイルから入る）。"
                    + "**保存の後で、管理 API から読み直して確かめる。**",
                    "#307 の段階 3 / #294 / ManageController.AddSaml2OAuth2Data");

                r.Target("POST /register（jwks に RSA と EC）→ 画面で保存 → GET registration_client_uri");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) jwks に RSA と EC の鍵を 1 本ずつ入れて登録する");

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],"
                        + "\"jwks\":{\"keys\":[" + JwsSigner.PublicRsaJwk(client) + ","
                        + JwsSigner.PublicEcJwk(client) + "]}}");

                    Assert.Equal(201, (int)created.StatusCode);

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    JsonResponse before = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    Assert.True(ClientRegistrationTests.HasJwkOf(before, "EC"),
                        "前提: 登録した EC の鍵が読めること");

                    r.Step("(2) 管理画面で redirect_uri を B に直して保存する");

                    Dictionary<string, string> form = ManageClientRegistration.Harvest(
                        await ManageClientRegistration.OpenEditAsync(client, clientId));

                    r.Verify("画面には EC の鍵の欄が無い",
                        !form.ContainsKey("JwkECDsaPublickey"),
                        "無い", form.ContainsKey("JwkECDsaPublickey") ? "**在る**" : "無い");

                    form["RedirectUriCode"] = UriB;

                    await ManageClientRegistration.PostAsync(client, form, "submit.Add");

                    r.Step("(3) 管理 API で読み直す");

                    JsonResponse after = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 200（registration_access_token も残る）", "200",
                        ((int)after.StatusCode).ToString());

                    r.VerifyEqual("画面で直した redirect_uri（B）が返る", "True",
                        after.ArrayContains("redirect_uris", UriB).ToString());

                    r.VerifyEqual("RSA の鍵は残る（画面に欄が在る）", "True",
                        ClientRegistrationTests.HasJwkOf(after, "RSA").ToString());

                    r.VerifyEqual("EC の鍵も残る（画面に欄が無い）", "True",
                        ClientRegistrationTests.HasJwkOf(after, "EC").ToString());

                    r.Note("**画面に欄の無い列は、保存のときに現行の行から持ち越す**"
                        + "（`registration_access_token` のハッシュと同じ扱い）。"
                        + "**持ち越していなかった頃は、画面で保存するたびに EC の鍵が消えていた。**");
                },

                //  **所有者を Admin にする** — **一覧と編集の画面は Admin 以上**を要る。
                "Admin");

                r.Done();
            }
        }

        /// <summary>応答の `jwks` に、その `kty` の鍵が在るか</summary>
        /// <param name="response">登録の応答（GET / PUT）</param>
        /// <param name="kty">`RSA` / `EC`</param>
        /// <returns>在れば true</returns>
        private static bool HasJwkOf(JsonResponse response, string kty)
        {
            if (!response.IsJson
                || !response.Json.TryGetProperty("jwks", out JsonElement jwks)
                || !jwks.TryGetProperty("keys", out JsonElement keys)
                || keys.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            foreach (JsonElement key in keys.EnumerateArray())
            {
                if (key.TryGetProperty("kty", out JsonElement value) && value.GetString() == kty)
                {
                    return true;
                }
            }

            return false;
        }

        #endregion

        #region RT-307.29

        /// <summary>RT-307.29 登録を消すと、全利用者の同意が消える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **同意の表の `ClientID` には外部キーが無い**（構成ファイルのクライアントの同意も記録するため）。
        /// **登録の行を消しても、同意は自動では消えない。**
        ///
        /// | 消し方 | 以前 | 今 |
        /// |---|---|---|
        /// | **動的登録の `DELETE`** | **所有者の同意だけ**を消していた | **全利用者の分**を消す |
        /// | **管理画面の削除** | **1 件も消していなかった** | **全利用者の分**を消す |
        ///
        /// **消した後で、利用者ごとの同意の一覧（`/Manage/ConsentGrants`）を読み直して確かめる。**
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30729_登録を消すと全利用者の同意が消える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-307.29",
                    "登録を消すと、**所有者以外の利用者の同意も消える**（動的登録の `DELETE`・管理画面の削除）",
                    "**同意の表の `ClientID` には外部キーが無い**ので、**登録を消しても同意は残る。** "
                    + "**`DELETE` は所有者の同意だけを、管理画面の削除は 1 件も消していなかった。** "
                    + "**消した後で、利用者ごとの同意の一覧を読み直して確かめる。**",
                    "RFC 7592 §2.3 / #272 の段階 2 / #294 / ConsentProvider.RevokeByClient");

                r.Target("DELETE registration_client_uri / POST /Manage/RemoveSaml2OAuth2Data → GET /Manage/ConsentGrants");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    //  **所有者とは別の利用者**（C）を作り、同意させる。
                    string consumer = "e2e_rt307_csm_" + Guid.NewGuid().ToString("N").Substring(0, 8);

                    Assert.True(ClientRegistrationTests.IsRedirect(await UsersAdmin.CreateAsync(
                        admin, consumer, consumer + "@example.com", "User")),
                        "前提: 同意する利用者を作れること");

                    try
                    {
                        using (IdPClient other = this.Client(targetKey))
                        {
                            Assert.True(await other.TrySignInAsync(consumer, ctx.Password),
                                "前提: 同意する利用者でサインインできること");

                            r.Step("(1) 登録 X を作り、所有者（B）と別の利用者（C）が同意する");

                            (ClientRegistration x, string xUri, string xToken) =
                                await ClientRegistrationTests.RegisterForConsentAsync(client, endpoint, token);

                            await Flows.EnsureConsentAsync(client, x, "openid");
                            await Flows.EnsureConsentAsync(other, x, "openid");

                            Assert.True(await ClientRegistrationTests.HasConsentAsync(other, x.ClientId),
                                "前提: C の同意の一覧に X が出ること");

                            Assert.True(await ClientRegistrationTests.HasConsentAsync(client, x.ClientId),
                                "前提: B の同意の一覧に X が出ること");

                            r.Step("(2) 動的登録の DELETE で X を消し、同意の一覧を読み直す");

                            JsonResponse deleted = await DynamicClientRegistration.DeleteAsync(
                                client, xUri, xToken);

                            r.VerifyEqual("HTTP の状態は 204", "204", ((int)deleted.StatusCode).ToString());

                            bool ownerHasX = await ClientRegistrationTests.HasConsentAsync(client, x.ClientId);
                            bool otherHasX = await ClientRegistrationTests.HasConsentAsync(other, x.ClientId);

                            r.Verify("所有者（B）の同意は消える", !ownerHasX,
                                "消える", ownerHasX ? "**残っている**" : "消えた");

                            r.Verify("別の利用者（C）の同意も消える", !otherHasX,
                                "消える", otherHasX ? "**残っている**" : "消えた");

                            r.Step("(3) 登録 Y を作って C が同意し、管理画面から Y を消して、同意の一覧を読み直す");

                            (ClientRegistration y, string _, string __) =
                                await ClientRegistrationTests.RegisterForConsentAsync(client, endpoint, token);

                            await Flows.EnsureConsentAsync(other, y, "openid");

                            Assert.True(await ClientRegistrationTests.HasConsentAsync(other, y.ClientId),
                                "前提: C の同意の一覧に Y が出ること");

                            bool removed = await ManageClientRegistration.RemoveOneAsync(client, y.ClientId);

                            r.Verify("管理画面から消せる", removed,
                                "消せる", removed ? "消せた" : "**消せない**");

                            bool otherHasY = await ClientRegistrationTests.HasConsentAsync(other, y.ClientId);

                            r.Verify("別の利用者（C）の同意も消える", !otherHasY,
                                "消える", otherHasY ? "**残っている**" : "消えた");

                            r.Note("**`DELETE` は、以前は所有者の同意だけを消していた**"
                                + "（`ConsentProvider.Revoke(所有者, client_id)`）。"
                                + "**管理画面の削除は、同意を 1 件も消していなかった。** "
                                + "**どちらも `ConsentProvider.RevokeByClient` で、全利用者の分を消すようにした。**");
                        }
                    }
                    finally
                    {
                        await UsersAdmin.DeleteByUserNameAsync(admin, consumer);
                    }
                },

                //  **所有者を Admin にする** — **管理画面の削除は Admin 以上**を要る。
                "Admin");

                r.Done();
            }
        }

        /// <summary>同意させるための登録を 1 件作る（#294）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="endpoint">registration_endpoint</param>
        /// <param name="token">専用 scope のアクセス トークン</param>
        /// <returns>クライアントと、registration_client_uri / registration_access_token</returns>
        private static async Task<(ClientRegistration, string, string)> RegisterForConsentAsync(
            IdPClient client, string endpoint, string token)
        {
            JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token,
                "{\"redirect_uris\":[\"" + UriA + "\"],\"scope\":\"openid\"}");

            Assert.Equal(201, (int)created.StatusCode);

            ClientRegistration registration = new ClientRegistration()
            {
                ClientId = created.String("client_id"),
                ClientSecret = created.String("client_secret"),
                RedirectUri = UriA
            };

            return (registration,
                created.String("registration_client_uri"),
                created.String("registration_access_token"));
        }

        /// <summary>その利用者の同意の一覧に、そのクライアントが出るか（#294）</summary>
        /// <param name="client">サインイン済みの IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <returns>出れば true</returns>
        /// <remarks>**一覧の取り消しのフォームに、`client_id` が hidden で入っている。**</remarks>
        private static async Task<bool> HasConsentAsync(IdPClient client, string clientId)
        {
            string html = await client.GetStringAsync("/Manage/ConsentGrants");

            return html != null
                && html.Contains("name=\"clientId\" value=\"" + clientId + "\"");
        }

        #endregion

        #region RT-487.4

        /// <summary>RT-487.4 authorization_signed_response_alg に none を登録させない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48704_JARMの署名algにnoneを登録させない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-487.4",
                    "動的登録は、authorization_signed_response_alg の none を invalid_client_metadata（400）で断る",
                    "**JARM §3 は、認可応答の署名の alg に `none` を認めない**（§2.2 は、JWT を署名するか、署名してから暗号化する）。"
                    + "**登録は、扱える alg（`JwsFactory.SupportedAlgs`）でなければ断る**（#370）が、`none` を測るテストが無かった。",
                    "JARM §3 / JARM §2.2 / #487");

                r.Target("POST /register（authorization_signed_response_alg=none）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    await this.VerifyRegistrationErrorAsync(r, client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"],\"authorization_signed_response_alg\":\"none\"}",
                        "署名しない JARM の応答は認めない");
                });

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>
        /// 発行者に許した `scope` の上限（`test.ps1` が渡す。無ければ空）（#307 の段階 6）
        /// </summary>
        /// <returns>空白区切りの scope</returns>
        private static string AllowedScope()
        {
            return Environment.GetEnvironmentVariable(
                "MPAS_SOFTWARE_STATEMENT_ALLOWED_SCOPE") ?? "";
        }

        /// <summary>上限を渡していない配備では Skip する（#307 の段階 6）</summary>
        private static void SkipIfNoAllowedScope()
        {
            Skip.If(string.IsNullOrEmpty(ClientRegistrationTests.AllowedScope()),
                "この配備は発行者の上限（allowed_scope）を設定していません"
                + "（test.ps1 -Launch が渡す。#307 の段階 6）。");
        }

        /// <summary>上限の外に在る scope を 1 つ返す（#307 の段階 6）</summary>
        /// <returns>scope</returns>
        /// <remarks>
        /// **`scopes_supported` に在って、上限には無い値**を選ぶ —
        /// **「知らない scope」ではなく「この発行者には許していない scope」**を測るためである。
        /// **`test.ps1` の上限は `openid` 系を広く含む**ので、**ここは `address` を避けて
        /// 固定の候補から選ぶ**（**上限に全部入っていたら Skip**）。
        /// </remarks>
        private static string ScopeOutsideAllowed()
        {
            List<string> allowed = new List<string>(
                ClientRegistrationTests.AllowedScope().Split(
                    new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));

            foreach (string candidate in new string[] { "address", "phone", "roles" })
            {
                if (!allowed.Contains(candidate))
                {
                    return candidate;
                }
            }

            Skip.If(true, "上限（allowed_scope）が、候補の scope を全て含んでいます"
                + "（test.ps1 の SoftwareStatementAllowedScope を狭めてください。#307 の段階 6）。");

            return "";
        }

        /// <summary>statement のクレーム（折り返し先も主張する）（#307 の段階 6）</summary>
        /// <param name="redirectUri">主張する折り返し先</param>
        /// <returns>クレーム</returns>
        private static Dictionary<string, object> StatementClaims(string redirectUri)
        {
            Dictionary<string, object> claims = ClientRegistrationTests.StatementClaims();

            claims["redirect_uris"] = new string[] { redirectUri };

            return claims;
        }

        /// <summary>2 本目の鍵を渡していない配備では Skip する（#307 の段階 6）</summary>
        private static void SkipIfNoRollover()
        {
            Skip.IfNot(
                Environment.GetEnvironmentVariable("MPAS_SOFTWARE_STATEMENT_ROLLOVER") == "true",
                "この配備は発行者の証明書を 1 本しか設定していません"
                + "（test.ps1 -Launch が 2 本渡す。#307 の段階 6）。");
        }

        /// <summary>
        /// 構成ファイル発の動的登録クライアント（`test.ps1` が渡す。無ければ空）（#307 の段階 5-b）
        /// </summary>
        /// <summary>サインイン中の利用者の名前を変える（#307 の段階 5-b）</summary>
        /// <param name="client">IdPClient（その利用者でサインイン済み）</param>
        /// <param name="newName">新しい利用者名</param>
        /// <param name="password">その利用者のパスワード（出力しないこと）</param>
        /// <returns>変えられたら true</returns>
        /// <remarks>
        /// **`/Manage/ChangeUserName` を送る**（`RT-277.4` と同じ経路）。
        ///
        /// **`Password` も送る** — **`[Required(AllowEmptyStrings = true)]`** なので、
        /// **項目ごと無いと検証に落ちて、画面が出し直されるだけ**になる
        /// （`RequirePasswordInEditingUserNameAndEmail` が true の配備でも通るよう、実際の値を送る）。
        /// </remarks>
        private static async Task<bool> RenameUserAsync(
            IdPClient client, string newName, string password)
        {
            string html = await client.GetStringAsync("/Manage/ChangeUserName");
            string token = Html.Antiforgery(html);

            if (string.IsNullOrEmpty(token))
            {
                return false;
            }

            System.Net.Http.HttpResponseMessage res = await client.PostFormAsync(
                "/Manage/ChangeUserName",
                new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", token },
                    { "UserNameForEdit", newName },
                    { "Password", password }
                });

            return ClientRegistrationTests.IsRedirect(res);
        }

        /// <summary>対象ごとのしるしを読む（#307 の段階 5-b）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="name">しるしの名前（接尾）</param>
        /// <returns>値（無ければ空）</returns>
        /// <remarks>
        /// **`MPAS_CORE_*` / `MPAS_NETFX_*` の作法**（`MPAS_CORE_MTLS` と同じ）。
        ///
        /// **対象ごとに分けないと、net48 のケースが「渡された」と見なして落ちる** —
        /// **しるしは process 全体に置かれる**ので、**net48 のケースも読んでしまう**
        /// （実測で踏んだ）。
        /// </remarks>
        private static string DcrCcEnv(string targetKey, string name)
        {
            string prefix = (targetKey == TestEnv.NetFxKey) ? "MPAS_NETFX_" : "MPAS_CORE_";

            return Environment.GetEnvironmentVariable(prefix + name) ?? "";
        }

        /// <summary>
        /// 構成ファイル発の動的登録クライアント（`test.ps1` が渡す。無ければ空）（#307 の段階 5-b）
        /// </summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>client_id</returns>
        /// <remarks>**net10.0 版にだけ渡される**（net48 は 1 本の JSON 文字列のため）。</remarks>
        private static string DcrCcClientId(string targetKey)
        {
            return ClientRegistrationTests.DcrCcEnv(targetKey, "DCR_CC_CLIENT_ID");
        }

        /// <summary>その client_secret（値は出力しないこと）（#307 の段階 5-b）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>client_secret</returns>
        private static string DcrCcClientSecret(string targetKey)
        {
            return ClientRegistrationTests.DcrCcEnv(targetKey, "DCR_CC_CLIENT_SECRET");
        }

        /// <summary>そのクライアントの `owner`（利用者名）（#307 の段階 5-b）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>利用者名</returns>
        private static string DcrCcOwner(string targetKey)
        {
            return ClientRegistrationTests.DcrCcEnv(targetKey, "DCR_CC_OWNER");
        }

        /// <summary>所有者を書いていない方の client_id（#307 の段階 5-b）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>client_id</returns>
        private static string DcrCcNoOwnerClientId(string targetKey)
        {
            return ClientRegistrationTests.DcrCcEnv(targetKey, "DCR_CC_NOOWNER_CLIENT_ID");
        }

        /// <summary>その client_secret（値は出力しないこと）（#307 の段階 5-b）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>client_secret</returns>
        private static string DcrCcNoOwnerSecret(string targetKey)
        {
            return ClientRegistrationTests.DcrCcEnv(targetKey, "DCR_CC_NOOWNER_CLIENT_SECRET");
        }

        #region RT-346.1

        /// <summary>プロファイルを強制する 4 つのメタデータ（#346）</summary>
        private static readonly string[] ProfileFlags = new string[]
        {
            "require_pushed_authorization_requests",
            "require_signed_request_object",
            "dpop_bound_access_tokens",
            "tls_client_certificate_bound_access_tokens"
        };

        /// <summary>RT-346.1 プロファイルを強制する 4 つのメタデータを、動的登録で立てて読み戻せる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT34601_強制のメタデータを立てて読み戻せる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-346.1",
                    "プロファイルを強制する 4 つのメタデータを、動的登録で立てられ、`GET` で読み戻せる。"
                    + "真偽値でなければ `400`。`PUT` で省いても下がらない",
                    "**4 つは、それぞれの RFC がクライアントのメタデータとして定める真偽値**である。"
                    + "**保存の経路（DB の列。方言で真偽値の形が違う）を通って、立てた値が残ること**を測る。"
                    + "**`\"true\"` の文字列を黙って false にすると、締めたつもりで締まっていない登録ができる**ので断る。"
                    + "**締める向きの項目なので、`PUT` では下げられない**（下げるのは管理画面から。#346 の決定）",
                    "RFC 9126 §6 / RFC 9101 §10.5 / RFC 9449 §5.2 / RFC 8705 §3.4 / RFC 7591 §3.2.2 / #346");

                r.Target("POST registration_endpoint / GET・PUT registration_client_uri");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) 4 つを true にして登録する");

                    string flags = string.Join(",", Array.ConvertAll(
                        ClientRegistrationTests.ProfileFlags, f => "\"" + f + "\":true"));

                    JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":[\"" + UriA + "\"]," + flags + "}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

                    foreach (string flag in ClientRegistrationTests.ProfileFlags)
                    {
                        r.VerifyEqual("登録の応答の " + flag + " は true", "true",
                            ClientRegistrationTests.FlagOf(created, flag));
                    }

                    string clientId = created.String("client_id");
                    string registrationAccessToken = created.String("registration_access_token");
                    string registrationClientUri = created.String("registration_client_uri");

                    r.Step("(2) GET で読み戻す（保存した行から作り直した応答）");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)read.StatusCode).ToString());

                    foreach (string flag in ClientRegistrationTests.ProfileFlags)
                    {
                        r.VerifyEqual("GET の " + flag + " は true", "true",
                            ClientRegistrationTests.FlagOf(read, flag));
                    }

                    r.Step("(3) 4 つを省いた PUT（全置換）をして、もう一度読む");

                    JsonResponse updated = await DynamicClientRegistration.UpdateAsync(
                        client, registrationClientUri, registrationAccessToken,
                        DynamicClientRegistration.UpdateMetadata(clientId, "", UriA));

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)updated.StatusCode).ToString());

                    JsonResponse reread = await DynamicClientRegistration.ReadAsync(
                        client, registrationClientUri, registrationAccessToken);

                    foreach (string flag in ClientRegistrationTests.ProfileFlags)
                    {
                        r.VerifyEqual("PUT の後の " + flag + " は true のまま", "true",
                            ClientRegistrationTests.FlagOf(reread, flag));
                    }

                    r.Step("(4) 何も立てずに登録する");

                    JsonResponse plain = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token, DynamicClientRegistration.Metadata(UriB));

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)plain.StatusCode).ToString());

                    foreach (string flag in ClientRegistrationTests.ProfileFlags)
                    {
                        r.VerifyEqual("登録の応答に " + flag + " は無い（省略は false）", "（無い）",
                            ClientRegistrationTests.FlagOf(plain, flag));
                    }

                    r.Step("(5) 真偽値でない値（文字列の \"true\"）で登録する");

                    foreach (string flag in ClientRegistrationTests.ProfileFlags)
                    {
                        JsonResponse wrong = await DynamicClientRegistration.RegisterAsync(
                            client, endpoint, token,
                            "{\"redirect_uris\":[\"" + UriA + "\"],\"" + flag + "\":\"true\"}");

                        r.VerifyEqual(flag + " が文字列なら 400 ＋ invalid_client_metadata",
                            "400 invalid_client_metadata",
                            ((int)wrong.StatusCode).ToString() + " " + (wrong.String("error") ?? "（無い）"));
                    }

                    r.Note("**判定（使わない要求を断ること）は、段階 2 で足す。** ここでは保存と読み戻しだけを測る。"
                        + "**`-UserStoreType` を切り替えて回すと、3 方言の列（Oracle は -1 / 0）を通る。**");
                });

                r.Done();
            }
        }

        /// <summary>応答の真偽値のメタデータを、文字列にして読む</summary>
        /// <param name="response">JsonResponse</param>
        /// <param name="name">名前</param>
        /// <returns>`true` / `false` / それ以外の型ならその JSON / 無ければ `（無い）`</returns>
        private static string FlagOf(JsonResponse response, string name)
        {
            if (response == null || !response.IsJson
                || response.Json.ValueKind != JsonValueKind.Object
                || !response.Json.TryGetProperty(name, out JsonElement value))
            {
                return "（無い）";
            }

            switch (value.ValueKind)
            {
                case JsonValueKind.True:
                    return "true";
                case JsonValueKind.False:
                    return "false";
                default:
                    return value.GetRawText();
            }
        }

        #endregion

        #region RT-433

        /// <summary>RT-433 form_post の応答は、redirect_uri が http / https のときだけ出す（javascript: などを form の action に出さない）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT433_formpostの応答はhttpかhttpsのredirect_uriのときだけ出す(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-433",
                    "**`response_mode=form_post` の応答は、`redirect_uri` が `http` / `https` のときだけ返す。"
                    + "`javascript:` スキームの `redirect_uri` は、自動 submit の form の action に出さず、エラー画面にする**",
                    "**form_post の画面は form の action を自動 submit する**（印 `data-mpas-autosubmit` の付いた form。#576 の前は `onload`）ので、"
                    + "**`http` / `https` 以外（`javascript:` など）は、OP のオリジンのスクリプトとして動く**（登録経由の XSS）。"
                    + "**`redirect_uris` はネイティブ アプリのカスタム スキームを正当に含む**ので登録側では絞らず、**出す側（form_post のシンク）で絞る**（#426 の post_logout とは違い、登録は通す）。",
                    "OAuth 2.0 Form Post Response Mode / 設計：CreateAuthorizationResponse（form_post のシンクを http・https に限る。#433）");

                r.Target("POST registration_endpoint（javascript: の redirect_uri）→ GET /authorize（response_mode=form_post・prompt=none）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    const string jsUri = "javascript:alert(document.domain)//";

                    r.Step("(1) javascript: の redirect_uri を動的登録する（登録側はスキームを絞らないので通る）");

                    JsonResponse js = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { jsUri })
                        + ",\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\"]}");

                    r.VerifyEqual("HTTP の状態は 201（登録は通る）", "201", ((int)js.StatusCode).ToString());

                    r.Step("(2) その client で、response_mode=form_post・prompt=none の認可要求を送る（consent_required が form_post のシンクを通る）");

                    AuthZResponse jsAuthz = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", js.String("client_id") },
                        { "redirect_uri", jsUri },
                        { "scope", "openid" },
                        { "state", "state-rt433" },
                        { "nonce", "nonce-rt433" },
                        { "response_mode", "form_post" },
                        { "prompt", "none" }
                    });

                    string jsBody = jsAuthz.Body ?? "";

                    r.Verify("自動 submit の form を出さない",
                        !jsBody.Contains("data-mpas-autosubmit"),
                        "出さない", jsBody.Contains("data-mpas-autosubmit") ? "**自動 submit の form が出た**" : "出さない");

                    r.Verify("http/https を求める理由つきのエラー画面",
                        jsBody.Contains("form_post requires an http or https redirect_uri"),
                        "理由つきのエラー画面", jsBody.Contains("form_post requires an http or https redirect_uri") ? "理由つきのエラー画面" : "**別の応答**");

                    r.Step("(2b) form_post.jwt（JARM）でも同じ（ガードは JARM の分岐より前にある）");

                    AuthZResponse jsJarm = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", js.String("client_id") },
                        { "redirect_uri", jsUri },
                        { "scope", "openid" },
                        { "state", "state-rt433jarm" },
                        { "nonce", "nonce-rt433jarm" },
                        { "response_mode", "form_post.jwt" },
                        { "prompt", "none" }
                    });

                    string jsJarmBody = jsJarm.Body ?? "";

                    r.Verify("form_post.jwt でも、自動 submit の form を出さずエラー画面にする",
                        !jsJarmBody.Contains("data-mpas-autosubmit")
                        && jsJarmBody.Contains("form_post requires an http or https redirect_uri"),
                        "理由つきのエラー画面",
                        (!jsJarmBody.Contains("data-mpas-autosubmit")
                        && jsJarmBody.Contains("form_post requires an http or https redirect_uri"))
                        ? "理由つきのエラー画面" : "**別の応答**");

                    r.Step("(3) 対照：https の redirect_uri なら、form_post は従来どおり出る");

                    JsonResponse ok = await DynamicClientRegistration.RegisterAsync(
                        client, endpoint, token,
                        "{\"redirect_uris\":" + JsonSerializer.Serialize(new string[] { UriA })
                        + ",\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\"]}");

                    r.VerifyEqual("HTTP の状態は 201", "201", ((int)ok.StatusCode).ToString());

                    AuthZResponse okAuthz = await client.AuthorizeAsync(new Dictionary<string, string>()
                    {
                        { "response_type", "code" },
                        { "client_id", ok.String("client_id") },
                        { "redirect_uri", UriA },
                        { "scope", "openid" },
                        { "state", "state-rt433b" },
                        { "nonce", "nonce-rt433b" },
                        { "response_mode", "form_post" },
                        { "prompt", "none" }
                    });

                    string okBody = okAuthz.Body ?? "";

                    r.Verify("http/https の form_post は、自動 submit の form を出す",
                        okBody.Contains("data-mpas-autosubmit"),
                        "出す", okBody.Contains("data-mpas-autosubmit") ? "出す" : "**出ない**");

                    r.Verify("その action は、登録した https の redirect_uri",
                        okBody.Contains("action=\"" + UriA + "\""),
                        UriA, okBody.Contains("action=\"" + UriA + "\"") ? UriA : "**別の action**");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-477.1

        /// <summary>RT-477.1 2048 ビットより短い RSA の鍵の client_assertion では認証しない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47701_2048ビットより短いRSAの鍵のclient_assertionでは認証しない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-477.1",
                    "**1024 ビットの RSA の鍵を jwks に登録したクライアントは、その鍵の client_assertion（PS256・RS256）で認証できない（invalid_client）。2048 ビットの鍵なら認証できる**",
                    "**RFC 7518 §3.3・§3.5 は、RS256・PS256 に 2048 ビット以上の鍵を求める**（MUST。FAPI 2.0 Security Profile §5.4.1 も同じ）。"
                    + "**以前は alg と鍵の種類だけを見ており、短い鍵で署名した JWT も検証が通った。** **登録の種別によらず当てる**（#477 の決め）。"
                    + "**鍵はテストの中で作る**（短い鍵を構成ファイルに置かない）。",
                    "RFC 7518 §3.3 / RFC 7518 §3.5 / FAPI 2.0 Security Profile §5.4.1 / #477");

                r.Target("POST /register（jwks に RSA の鍵 1 本 ＋ private_key_jwt）→ POST /revoke（client_assertion で認証する）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    using (RSA weak = RSA.Create(1024))
                    using (RSA strong = RSA.Create(2048))
                    {
                        r.Step("(1) 1024 ビットの鍵で登録する（登録では断らない。鍵は検証のときに見る）");

                        string weakId = await ClientRegistrationTests.RegisterWithRsaKeyAsync(
                            r, client, endpoint, token, weak, "private_key_jwt");

                        r.Step("(2) その鍵で署名した client_assertion（PS256・RS256）は、認証が通らない");

                        foreach (string alg in new string[] { "PS256", "RS256" })
                        {
                            JsonResponse res = await client.RevokeAsync(new Dictionary<string, string>()
                            {
                                { "token", "not-a-token" },
                                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" },
                                { "client_assertion", ClientRegistrationTests.SignWith(weak, alg,
                                    ClientRegistrationTests.AssertionPayloadOf(client, weakId)) }
                            });

                            r.VerifyEqual("**" + alg + "：HTTP の状態は 401**", "401", ((int)res.StatusCode).ToString());
                            r.VerifyEqual("**" + alg + "：error は invalid_client**", "invalid_client", res.Error ?? "（無い）");
                        }

                        r.Step("(3)（対照）2048 ビットの鍵なら、client_assertion で認証が通る（JWK に alg の無い鍵は RS256 でだけ使う。#552）");

                        string strongId = await ClientRegistrationTests.RegisterWithRsaKeyAsync(
                            r, client, endpoint, token, strong, "private_key_jwt");

                        JsonResponse ok = await client.RevokeAsync(new Dictionary<string, string>()
                        {
                            { "token", "not-a-token" },
                            { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" },
                            { "client_assertion", ClientRegistrationTests.SignWith(strong, "RS256",
                                ClientRegistrationTests.AssertionPayloadOf(client, strongId)) }
                        });

                        r.VerifyEqual("HTTP の状態は 200", "200", ((int)ok.StatusCode).ToString());
                    }
                });

                r.Done();
            }
        }

        #endregion

        #region RT-477.2

        /// <summary>RT-477.2 2048 ビットより短い RSA の鍵の Request Object は受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT47702_2048ビットより短いRSAの鍵のRequestObjectは受けない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-477.2",
                    "**1024 ビットの RSA の鍵を jwks に登録したクライアントの、その鍵で署名した Request Object は、PAR で断る（invalid_request。使える鍵が無い）。2048 ビットの鍵なら受ける**",
                    "**RFC 7518 §3.3 は、RS256 に 2048 ビット以上の鍵を求める**（MUST。FAPI 2.0 Security Profile §5.4.1 も同じ）。"
                    + "**Request Object の検証鍵は、クライアント認証と同じ部品で選ぶ**（`VerifyingJwsOf`）。**短い鍵は、登録されていないのと同じ**に扱う。",
                    "RFC 7518 §3.3 / RFC 9126 §2.1 / FAPI 2.0 Security Profile §5.4.1 / #477");

                r.Target("POST /register（jwks に RSA の鍵 1 本 ＋ client_secret_basic）→ POST /par（request に RS256・PS256 の Request Object）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    using (RSA weak = RSA.Create(1024))
                    using (RSA strong = RSA.Create(2048))
                    {
                        r.Step("(1) 1024 ビットの鍵で登録し、その鍵で署名した Request Object を PAR に送る");

                        (string ClientId, string ClientSecret) weakReg = await ClientRegistrationTests.RegisterWithRsaKeyAndSecretAsync(
                            r, client, endpoint, token, weak);

                        foreach (string alg in new string[] { "RS256", "PS256" })
                        {
                            JsonResponse denied = await ClientRegistrationTests.ParWithRequestObjectAsync(client, weak, alg, weakReg);

                            r.VerifyEqual("**" + alg + "：HTTP の状態は 400**", "400", ((int)denied.StatusCode).ToString());
                            r.VerifyEqual("**" + alg + "：error は invalid_request**", "invalid_request", denied.Error ?? "（無い）");
                            r.Verify("**" + alg + "：断った理由は、使える鍵が無いこと（RSA の鍵は 2048 ビット以上）**",
                                (denied.String("error_description") ?? "").Contains("2048"),
                                "2048 ビットに触れる説明", denied.String("error_description") ?? "（無い）");
                            r.Verify(alg + "：request_uri を返さない", string.IsNullOrEmpty(denied.String("request_uri")),
                                "返さない", string.IsNullOrEmpty(denied.String("request_uri")) ? "返さなかった" : "**返した**");
                        }

                        r.Step("(2)（対照）2048 ビットの鍵なら、同じ形の Request Object を受ける");

                        (string ClientId, string ClientSecret) strongReg = await ClientRegistrationTests.RegisterWithRsaKeyAndSecretAsync(
                            r, client, endpoint, token, strong);

                        JsonResponse accepted = await ClientRegistrationTests.ParWithRequestObjectAsync(client, strong, "RS256", strongReg);

                        r.VerifyEqual("HTTP の状態は 201", "201", ((int)accepted.StatusCode).ToString());
                        r.Verify("request_uri が返る", !string.IsNullOrEmpty(accepted.String("request_uri")),
                            "返る", string.IsNullOrEmpty(accepted.String("request_uri")) ? "**返らない**（" + accepted.ToString() + "）" : "返った");
                    }
                });

                r.Done();
            }
        }

        #endregion

        #region RT-552.1

        /// <summary>RT-552.1 1 つの RSA の鍵は、1 つの alg でだけ client_assertion を受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55201_1つのRSAの鍵は1つのalgでだけclient_assertionを受ける(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-552.1",
                    "**1 つの RSA の鍵で受ける client_assertion の alg は 1 つだけ**：JWK の alg が在ればそれ、無ければ登録の token_endpoint_auth_signing_alg、それも無ければ RS256（normal の登録）。**ほかの alg（RS256 と PS256 の取り違え）は invalid_client**",
                    "**RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つのアルゴリズムで使い、暗号の操作のときにそれを確かめることを求める**（MUST）。"
                    + "**以前は鍵の種類（kty）しか見ず、同じ RSA の鍵で RS256 と PS256 の両方を受けていた。**"
                    + "**JWK の alg（RFC 7517 §4.4）→ 登録の alg → 既定、の順で 1 つに決める**（#552 の決め）。**鍵はテストの中で作る。**",
                    "RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Registration 1.0 §2 / #552");

                r.Target("POST /register（jwks に RSA の鍵 1 本 ＋ private_key_jwt）→ POST /revoke（client_assertion で認証する）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    using (RSA unlabeled = RSA.Create(2048))
                    using (RSA labeled = RSA.Create(2048))
                    using (RSA registered = RSA.Create(2048))
                    {
                        r.Step("(1) JWK に alg の無い鍵・alg の登録なし：RS256 だけを受け、PS256 は断る");

                        string unlabeledId = await ClientRegistrationTests.RegisterForAlgAsync(
                            r, client, endpoint, token, ClientRegistrationTests.PublicJwkOf(unlabeled), null);

                        await ClientRegistrationTests.VerifyAssertionAlgAsync(r, client, unlabeled, unlabeledId, "RS256", "PS256");

                        r.Step("(2) JWK の alg が PS256 の鍵・alg の登録なし：PS256 だけを受け、RS256 は断る");

                        string labeledId = await ClientRegistrationTests.RegisterForAlgAsync(
                            r, client, endpoint, token, ClientRegistrationTests.PublicJwkOf(labeled, "PS256"), null);

                        await ClientRegistrationTests.VerifyAssertionAlgAsync(r, client, labeled, labeledId, "PS256", "RS256");

                        r.Step("(3) JWK に alg の無い鍵・token_endpoint_auth_signing_alg が PS256：PS256 だけを受け、RS256 は断る");

                        string registeredId = await ClientRegistrationTests.RegisterForAlgAsync(
                            r, client, endpoint, token, ClientRegistrationTests.PublicJwkOf(registered), "PS256");

                        await ClientRegistrationTests.VerifyAssertionAlgAsync(r, client, registered, registeredId, "PS256", "RS256");

                        r.Note("**(3) の RS256 は、登録の alg の確かめ（#262）でも断る。** (1)・(2) が、この Issue で断るようにした分である。");
                    }
                });

                r.Done();
            }
        }

        /// <summary>jwks（RSA の鍵 1 本）・private_key_jwt・署名の alg の登録で、動的に登録する（RT-552.1）</summary>
        /// <returns>client_id</returns>
        private static async Task<string> RegisterForAlgAsync(
            TestReport r, IdPClient client, string endpoint, string token, string jwk, string signingAlg)
        {
            JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token,
                "{\"redirect_uris\":[\"" + UriA + "\"],"
                + "\"scope\":\"openid\","
                + "\"token_endpoint_auth_method\":\"private_key_jwt\","
                + (string.IsNullOrEmpty(signingAlg) ? "" : "\"token_endpoint_auth_signing_alg\":\"" + signingAlg + "\",")
                + "\"jwks\":{\"keys\":[" + jwk + "]}}");

            r.VerifyEqual("登録：HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

            string clientId = created.String("client_id");

            Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること（" + created.ToString() + "）");

            return clientId;
        }

        /// <summary>鍵の alg の client_assertion は通り、もう一方の alg は invalid_client になることを確かめる（RT-552.1）</summary>
        private static async Task VerifyAssertionAlgAsync(
            TestReport r, IdPClient client, RSA rsa, string clientId, string acceptedAlg, string refusedAlg)
        {
            JsonResponse ok = await client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", "not-a-token" },
                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" },
                { "client_assertion", ClientRegistrationTests.SignWith(rsa, acceptedAlg,
                    ClientRegistrationTests.AssertionPayloadOf(client, clientId)) }
            });

            r.VerifyEqual("**" + acceptedAlg + "：HTTP の状態は 200**", "200", ((int)ok.StatusCode).ToString());

            JsonResponse denied = await client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", "not-a-token" },
                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" },
                { "client_assertion", ClientRegistrationTests.SignWith(rsa, refusedAlg,
                    ClientRegistrationTests.AssertionPayloadOf(client, clientId)) }
            });

            r.VerifyEqual("**" + refusedAlg + "：HTTP の状態は 401**", "401", ((int)denied.StatusCode).ToString());
            r.VerifyEqual("**" + refusedAlg + "：error は invalid_client**", "invalid_client", denied.Error ?? "（無い）");
        }

        #endregion

        #region RT-552.2

        /// <summary>RT-552.2 JWT Bearer のグラントの assertion も、RSA の鍵の 1 つの alg でだけ受ける</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55202_JWT_Bearerのassertionも鍵の1つのalgでだけ受ける(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-552.2",
                    "**JWT Bearer のグラントの assertion も、JWK に alg の無い RSA の鍵を 1 つの alg でだけ受ける**：登録の token_endpoint_auth_signing_alg が RSA の alg ならそれ、無ければ RS256。**ほかの alg は invalid_client で、トークンを出さない**",
                    "**RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つのアルゴリズムで使うことを求める**（MUST）。"
                    + "**このグラントには alg の登録項目が無いので、同じ鍵を client_assertion と同じ alg で使う**（#552 の決め。別モデルのレビューで、登録を見ずに RS256 にしていたのを直した）。**鍵はテストの中で作る。**",
                    "RFC 8725 §3.1 / RFC 7523 §3 / #552");

                r.Target("POST /register（jwks に RSA の鍵 1 本・JWT Bearer のグラント）→ POST /token（grant_type=jwt-bearer）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    using (RSA unlabeled = RSA.Create(2048))
                    using (RSA registered = RSA.Create(2048))
                    {
                        r.Step("(1) JWK に alg の無い鍵・alg の登録なし：RS256 だけを受け、PS256 は断る");

                        string unlabeledId = await ClientRegistrationTests.RegisterForJwtBearerAsync(
                            r, client, endpoint, token, ClientRegistrationTests.PublicJwkOf(unlabeled), null);

                        await ClientRegistrationTests.VerifyJwtBearerAlgAsync(r, client, unlabeled, unlabeledId, "RS256", "PS256");

                        r.Step("(2) JWK に alg の無い鍵・token_endpoint_auth_signing_alg が PS256：PS256 だけを受け、RS256 は断る");

                        string registeredId = await ClientRegistrationTests.RegisterForJwtBearerAsync(
                            r, client, endpoint, token, ClientRegistrationTests.PublicJwkOf(registered), "PS256");

                        await ClientRegistrationTests.VerifyJwtBearerAlgAsync(r, client, registered, registeredId, "PS256", "RS256");
                    }
                });

                r.Done();
            }
        }

        /// <summary>jwks（RSA の鍵 1 本）・JWT Bearer のグラント・署名の alg の登録で、動的に登録する（RT-552.2）</summary>
        /// <returns>client_id</returns>
        private static async Task<string> RegisterForJwtBearerAsync(
            TestReport r, IdPClient client, string endpoint, string token, string jwk, string signingAlg)
        {
            JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token,
                "{\"redirect_uris\":[\"" + UriA + "\"],"
                + "\"scope\":\"openid profile email\","
                + "\"grant_types\":[\"authorization_code\",\"urn:ietf:params:oauth:grant-type:jwt-bearer\"],"
                + "\"token_endpoint_auth_method\":\"private_key_jwt\","
                + (string.IsNullOrEmpty(signingAlg) ? "" : "\"token_endpoint_auth_signing_alg\":\"" + signingAlg + "\",")
                + "\"jwks\":{\"keys\":[" + jwk + "]}}");

            r.VerifyEqual("登録：HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

            string clientId = created.String("client_id");

            Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること（" + created.ToString() + "）");

            return clientId;
        }

        /// <summary>鍵の alg の assertion でトークンが出て、もう一方の alg は invalid_client になることを確かめる（RT-552.2）</summary>
        private static async Task VerifyJwtBearerAlgAsync(
            TestReport r, IdPClient client, RSA rsa, string clientId, string acceptedAlg, string refusedAlg)
        {
            JsonResponse ok = await client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer" },
                { "assertion", ClientRegistrationTests.SignWith(rsa, acceptedAlg,
                    ClientRegistrationTests.AssertionPayloadOf(client, clientId)) }
            });

            r.Verify("**" + acceptedAlg + "：access_token が返る**", !string.IsNullOrEmpty(ok.AccessToken),
                "あり", string.IsNullOrEmpty(ok.AccessToken)
                    ? "**なし**（error=" + (ok.Error ?? "なし") + " / " + ok.ErrorDescription + "）" : "あり（値は伏せる）");

            JsonResponse denied = await client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer" },
                { "assertion", ClientRegistrationTests.SignWith(rsa, refusedAlg,
                    ClientRegistrationTests.AssertionPayloadOf(client, clientId)) }
            });

            r.Verify("**" + refusedAlg + "：access_token を返さない**", string.IsNullOrEmpty(denied.AccessToken),
                "なし", string.IsNullOrEmpty(denied.AccessToken) ? "なし" : "**あり**");
            r.VerifyEqual("**" + refusedAlg + "：error は invalid_client**", "invalid_client", denied.Error ?? "（無い）");
        }

        #endregion

        #region RT-477 の補助

        /// <summary>RSA の公開鍵だけの JWK（JSON）</summary>
        /// <param name="rsa">RSA</param>
        /// <param name="alg">JWK の alg（null なら入れない。#552）</param>
        /// <returns>JWK の JSON</returns>
        private static string PublicJwkOf(RSA rsa, string alg = null)
        {
            RSAParameters p = rsa.ExportParameters(false);

            Dictionary<string, string> jwk = new Dictionary<string, string>()
            {
                { "kty", "RSA" },
                { "use", "sig" },
                { "n", Base64Url.Encode(p.Modulus) },
                { "e", Base64Url.Encode(p.Exponent) }
            };

            if (alg != null)
            {
                jwk.Add("alg", alg);
            }

            return JsonSerializer.Serialize(jwk);
        }

        /// <summary>jwks（RSA の鍵 1 本）と認証の方法で、動的に登録する</summary>
        /// <returns>client_id</returns>
        private static async Task<string> RegisterWithRsaKeyAsync(
            TestReport r, IdPClient client, string endpoint, string token, RSA rsa, string authMethod)
        {
            return (await ClientRegistrationTests.RegisterWithRsaKeyCoreAsync(r, client, endpoint, token, rsa, authMethod)).ClientId;
        }

        /// <summary>jwks（RSA の鍵 1 本）と client_secret_basic で、動的に登録する</summary>
        /// <returns>client_id と client_secret（出力しないこと）</returns>
        private static Task<(string ClientId, string ClientSecret)> RegisterWithRsaKeyAndSecretAsync(
            TestReport r, IdPClient client, string endpoint, string token, RSA rsa)
        {
            return ClientRegistrationTests.RegisterWithRsaKeyCoreAsync(r, client, endpoint, token, rsa, "client_secret_basic");
        }

        /// <summary>jwks（RSA の鍵 1 本）で、動的に登録する（本体）</summary>
        private static async Task<(string ClientId, string ClientSecret)> RegisterWithRsaKeyCoreAsync(
            TestReport r, IdPClient client, string endpoint, string token, RSA rsa, string authMethod)
        {
            JsonResponse created = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token,
                "{\"redirect_uris\":[\"" + UriA + "\"],"
                + "\"scope\":\"openid\","
                + "\"token_endpoint_auth_method\":\"" + authMethod + "\","
                + "\"jwks\":{\"keys\":[" + ClientRegistrationTests.PublicJwkOf(rsa) + "]}}");

            r.VerifyEqual(rsa.KeySize + " ビットの鍵の登録：HTTP の状態は 201", "201", ((int)created.StatusCode).ToString());

            string clientId = created.String("client_id");

            Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること（" + created.ToString() + "）");

            return (clientId, created.String("client_secret"));
        }

        /// <summary>client_assertion のペイロード（RFC 7523 §3。aud は issuer。RFC 10070 §4）</summary>
        private static Dictionary<string, object> AssertionPayloadOf(IdPClient client, string clientId)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            return new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", client.Issuer() },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };
        }

        /// <summary>与えた RSA の鍵で JWS を作る（RS256・PS256）</summary>
        /// <param name="rsa">署名鍵</param>
        /// <param name="alg">RS256 / PS256</param>
        /// <param name="payload">ペイロード</param>
        /// <returns>JWS（コンパクト形式）</returns>
        /// <remarks>
        /// **`JwsSigner` は構成ファイルの鍵（2048 ビット）で署名する**ので、テストの中で作った鍵で署名するために使う。
        /// </remarks>
        private static string SignWith(RSA rsa, string alg, IDictionary<string, object> payload)
        {
            string header = Base64Url.Encode(Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(new Dictionary<string, string>() { { "alg", alg }, { "typ", "JWT" } })));
            string body = Base64Url.Encode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload)));

            byte[] signature = rsa.SignData(Encoding.ASCII.GetBytes(header + "." + body),
                HashAlgorithmName.SHA256, alg == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);

            return header + "." + body + "." + Base64Url.Encode(signature);
        }

        /// <summary>Request Object（RS256・PS256）を、Basic で認証して PAR に送る</summary>
        private static Task<JsonResponse> ParWithRequestObjectAsync(
            IdPClient client, RSA rsa, string alg, (string ClientId, string ClientSecret) reg)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string state = "state-rt477-" + Guid.NewGuid().ToString("N").Substring(0, 8);

            string requestObject = ClientRegistrationTests.SignWith(rsa, alg, new Dictionary<string, object>()
            {
                { "iss", reg.ClientId },
                { "aud", client.Issuer() },
                { "iat", now },
                { "nbf", now },
                { "exp", now + 300 },
                { "jti", Guid.NewGuid().ToString("N") },
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", UriA },
                { "scope", "openid" },
                { "state", state },
                { "nonce", "nonce-" + state }
            });

            return client.PostJsonWithBasicAuthAsync("/par",
                new Dictionary<string, string>()
                {
                    { "client_id", reg.ClientId },
                    { "request", requestObject }
                },
                reg.ClientId, reg.ClientSecret);
        }

        #endregion

        #region RT-488.22

        /// <summary>RT-488.22 動的登録の口は、software_statement の中の型の違う値で落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48822_software_statementの中の型の違う値で落ちない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.22",
                    "**動的登録の口 : 署名の合う `software_statement` の `iss`・`software_id` が文字列でない、`redirect_uris` が文字列・数の配列、`exp`・`iat` が数でない、`aud` がオブジェクトのとき、500 にもリダイレクトにもならず、エラー応答の形で返す**",
                    "**読めない statement は `invalid_software_statement` で断る**（RFC 7591 §3.2.2）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。",
                    "#488 / RFC 7591 §2.3 / RFC 7591 §3.2.2");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                r.Target("POST registration_endpoint（software_statement だけを変える）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    UnreadableInput u = new UnreadableInput(r, client.Target);

                    foreach (KeyValuePair<string, object[]> claim in new Dictionary<string, object[]>()
                    {
                        { "iss が数", new object[] { "iss", 1 } },
                        { "software_id が配列", new object[] { "software_id", new object[] { "x" } } },
                        { "redirect_uris が文字列", new object[] { "redirect_uris", UriA } },
                        { "redirect_uris が数の配列", new object[] { "redirect_uris", new object[] { 1, 2 } } },
                        { "exp が文字列", new object[] { "exp", "abc" } },
                        { "iat がオブジェクト", new object[] { "iat", new Dictionary<string, object>() } },
                        { "aud がオブジェクト", new object[] { "aud", new Dictionary<string, object>() { { "a", 1 } } } }
                    })
                    {
                        Dictionary<string, object> claims = ClientRegistrationTests.StatementClaims();
                        claims[(string)claim.Value[0]] = claim.Value[1];

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(client, endpoint, token,
                            "{\"redirect_uris\":[\"" + UriA + "\"],\"software_statement\":\""
                            + JwsSigner.SignRS256(client, claims) + "\"}");
                        u.Add(claim.Key, res);

                        //  **受けた登録は消す**（後のテストに残さない）。
                        if ((int)res.StatusCode == 201)
                        {
                            await DynamicClientRegistration.DeleteAsync(client,
                                res.String("registration_client_uri"), res.String("registration_access_token"));
                        }
                    }

                    u.Report("動的登録の口は、software_statement の中の型の違う値で落ちない");
                });

                r.Done();
            }
        }

        #endregion

        #region RT-526.1

        /// <summary>RT-526.1 software_statement の aud が文字列でなければ、500 にせず invalid_software_statement で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52601_software_statementのaudが文字列でなければ断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-526.1",
                    "**動的登録の口 : 署名の合う `software_statement` の `aud` がオブジェクト・数なら、500 にせず `400` ＋ `invalid_software_statement` で断る。`aud` が issuer の文字列なら受け、issuer と文字列でない値の混ざった配列も、issuer が在るので受ける**",
                    "**`aud` は文字列か文字列の配列**（RFC 7519 §4.1.3）。**文字列でない値は一致しないとして扱い、配列の中の文字列でない要素は飛ばす**"
                    + "（以前は `(string)` で変えようとして例外になり、500 になっていた）。**在る `aud` が一致しなければ断る**（`SoftwareStatementProvider` の 8）。",
                    "#526 / RFC 7519 §4.1.3 / RFC 7591 §3.2.2");

                ClientRegistrationTests.SkipIfNoSoftwareStatement();

                r.Target("POST registration_endpoint（software_statement の aud だけを変える）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    string issuer = client.Issuer();
                    int n = 1;

                    foreach (KeyValuePair<string, object> aud in new Dictionary<string, object>()
                    {
                        { "aud がオブジェクト", new Dictionary<string, object>() { { "a", 1 } } },
                        { "aud が issuer を値に持つオブジェクト", new Dictionary<string, object>() { { "aud", issuer } } },
                        { "aud が数", 1 }
                    })
                    {
                        r.Step("(" + n++ + ") " + aud.Key + "は断る");

                        Dictionary<string, object> claims = ClientRegistrationTests.StatementClaims();
                        claims["aud"] = aud.Value;

                        await this.VerifyStatementErrorAsync(r, client, endpoint, token,
                            JwsSigner.SignRS256(client, claims), "invalid_software_statement",
                            "aud が文字列でなければ、この認可サーバ宛てとは言えない");
                    }

                    foreach (KeyValuePair<string, object> aud in new Dictionary<string, object>()
                    {
                        { "aud が issuer の文字列（対照）", issuer },
                        { "aud が、オブジェクト・数と issuer の配列", new object[] { new Dictionary<string, object>() { { "a", 1 } }, 1, issuer } }
                    })
                    {
                        r.Step("(" + n++ + ") " + aud.Key + "は受ける");

                        Dictionary<string, object> claims = ClientRegistrationTests.StatementClaims();
                        claims["aud"] = aud.Value;

                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(client, endpoint, token,
                            "{\"redirect_uris\":[\"" + UriA + "\"],\"software_statement\":\""
                            + JwsSigner.SignRS256(client, claims) + "\"}");

                        r.VerifyEqual("HTTP の状態は 201（登録した）", "201", ((int)res.StatusCode).ToString());

                        //  **受けた登録は消す**（後のテストに残さない）。
                        if ((int)res.StatusCode == 201)
                        {
                            await DynamicClientRegistration.DeleteAsync(client,
                                res.String("registration_client_uri"), res.String("registration_access_token"));
                        }
                    }
                });

                r.Done();
            }
        }

        #endregion

        #region RT-627.1・RT-627.2・RT-627.3・RT-632.4

        /// <summary>RT-627.1 登録の scope を狭めた後の更新は、外した scope のアクセス トークンを出さない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62701_登録のscopeを狭めた後の更新は外したscopeを出さない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-627.1",
                    "**登録の `scope` を `openid email` から `openid` に狭めた後、それより前に出した refresh_token で更新すると、アクセス トークンの `scope` に `email` が無い。新しい refresh_token は元の範囲（`openid email`）を持ち、登録を戻すと `email` が戻る**",
                    "**更新でも、預けた範囲を今の登録の範囲で絞ってから作る**（ほかのグラントと同じ。以前は預けた範囲のままで、外した `email` のアクセス トークンを作り続けられた）。"
                    + "**入れ替えて出す新しい refresh_token の範囲は、要求の refresh_token の範囲と同じ**（RFC 6749 §6 の MUST）なので、絞るのはアクセス トークンだけである。",
                    "#627 / RFC 6749 §6");

                r.Target("POST /token（grant_type=refresh_token。登録の scope を PUT で狭めた後）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) scope を openid email にして登録し、openid email の refresh_token を受け取る");

                    (ClientRegistration reg, string uri, string rat, string refreshToken) =
                        await ClientRegistrationTests.RegisterAndGetRefreshTokenAsync(client, endpoint, token);

                    r.Step("(2) 登録の scope を openid に狭める（PUT）");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "openid");

                    r.Step("(3) (1) の refresh_token で更新する");

                    JsonResponse refreshed = await Flows.RefreshAsync(client, reg, refreshToken);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)refreshed.StatusCode).ToString());

                    List<string> scopes = Jwt.Scopes(Jwt.Payload(refreshed.String("access_token") ?? ""));

                    r.Observe("アクセス トークンの scope", string.Join(" ", scopes));
                    r.VerifyEqual("登録に残した openid は載る", "True", scopes.Contains("openid").ToString());
                    r.VerifyEqual("登録から外した email は載らない", "False", scopes.Contains("email").ToString());

                    string rotated = refreshed.String("refresh_token");

                    Assert.False(string.IsNullOrEmpty(rotated), "前提: 入れ替えた refresh_token が返ること");

                    r.Step("(4) 登録の scope を openid email に戻し、(3) の新しい refresh_token で更新する");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "openid email");

                    JsonResponse again = await Flows.RefreshAsync(client, reg, rotated);

                    r.VerifyEqual("HTTP の状態は 200", "200", ((int)again.StatusCode).ToString());

                    List<string> againScopes = Jwt.Scopes(Jwt.Payload(again.String("access_token") ?? ""));

                    r.Observe("アクセス トークンの scope", string.Join(" ", againScopes));
                    r.VerifyEqual("新しい refresh_token は元の範囲を持つので、email が戻る", "True",
                        againScopes.Contains("email").ToString());
                });

                r.Done();
            }
        }

        /// <summary>RT-627.2 登録の scope が預けた範囲と重ならなくなった後の更新は、invalid_grant で断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62702_登録のscopeが重ならなくなった後の更新は断る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-627.2",
                    "**登録の `scope` を `profile`（預けた `openid email` と重ならない）にした後、それより前に出した refresh_token で更新すると、`400` ＋ `invalid_grant` で断り、アクセス トークンを出さない。登録を `openid email` に戻しても、その refresh_token は使えない**",
                    "**絞った結果が空なら、範囲の無いアクセス トークンを出さずに断る**（以前は預けた範囲のまま出していた）。"
                    + "**refresh_token を消費した後で断るので、その refresh_token は無効になる**（`invalid_grant`。要求に scope は無いので `invalid_scope` ではない。人の判断）。",
                    "#627 / RFC 6749 §5.2");

                r.Target("POST /token（grant_type=refresh_token。登録の scope を PUT で重ならないものにした後）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) scope を openid email にして登録し、openid email の refresh_token を受け取る");

                    (ClientRegistration reg, string uri, string rat, string refreshToken) =
                        await ClientRegistrationTests.RegisterAndGetRefreshTokenAsync(client, endpoint, token);

                    r.Step("(2) 登録の scope を profile にする（PUT）");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "profile");

                    r.Step("(3) (1) の refresh_token で更新する");

                    JsonResponse refreshed = await Flows.RefreshAsync(client, reg, refreshToken);

                    r.VerifyEqual("HTTP の状態は 400", "400", ((int)refreshed.StatusCode).ToString());
                    r.VerifyEqual("error は invalid_grant", "invalid_grant", refreshed.String("error") ?? "（無い）");
                    r.Verify("アクセス トークンを出さない", string.IsNullOrEmpty(refreshed.String("access_token")),
                        "出さない", string.IsNullOrEmpty(refreshed.String("access_token")) ? "出さない" : "**出した**");

                    r.Step("(4) 登録の scope を openid email に戻し、(1) の refresh_token で更新し直す");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "openid email");

                    JsonResponse retried = await Flows.RefreshAsync(client, reg, refreshToken);

                    r.VerifyEqual("error は invalid_grant（断った refresh_token は、登録を戻しても使えない）", "invalid_grant",
                        retried.String("error") ?? "（無い）");
                    r.Verify("アクセス トークンを出さない", string.IsNullOrEmpty(retried.String("access_token")),
                        "出さない", string.IsNullOrEmpty(retried.String("access_token")) ? "出さない" : "**出した**");
                });

                r.Done();
            }
        }

        /// <summary>RT-627.3 refresh_token の照会も、今の登録の scope で絞る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT62703_refresh_tokenの照会も今の登録のscopeで絞る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-627.3",
                    "**登録の `scope` を `openid` に狭めた後、refresh_token を照会すると `active=true` で `scope` は `openid`。`profile`（重ならない）にした後は `active=false`**",
                    "**照会は、更新で出すものと同じ範囲を返す**（更新で断られるものは `active=false`。#294 と同じ考え）。",
                    "#627 / RFC 7662 §2.2");

                r.Target("POST /introspect（token_type_hint=refresh_token。登録の scope を PUT で変えた後）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) scope を openid email にして登録し、openid email の refresh_token を受け取る");

                    (ClientRegistration reg, string uri, string rat, string refreshToken) =
                        await ClientRegistrationTests.RegisterAndGetRefreshTokenAsync(client, endpoint, token);

                    r.Step("(2) 登録の scope を openid に狭めて、照会する");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "openid");

                    JsonResponse narrowed = await Flows.IntrospectAsync(client, reg, refreshToken, "refresh_token");

                    r.VerifyEqual("active は true（JSON の真偽値）", "True", narrowed.KindOf("active").ToString());
                    r.VerifyEqual("scope は openid（email は外れる）", "openid", narrowed.String("scope") ?? "（無い）");

                    r.Step("(3) 登録の scope を profile にして、照会する");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "profile");

                    JsonResponse disjoint = await Flows.IntrospectAsync(client, reg, refreshToken, "refresh_token");

                    r.VerifyEqual("active は false（JSON の真偽値。更新で断られる）", "False", disjoint.KindOf("active").ToString());
                });

                r.Done();
            }
        }

        /// <summary>RT-632.4 更新の要求の scope と、今の登録の scope の両方で絞る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63204_更新の要求のscopeと今の登録のscopeの両方で絞る(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-632.4",
                    "**登録の `scope` を `openid` に狭めた後、`openid email` の refresh_token を `scope=email` で更新すると `400` ＋ `invalid_scope` で、同じ refresh_token を `scope=openid email` で更新すると、アクセス トークンと応答の `scope` は `openid`**",
                    "**作る範囲は、元の範囲 ∩ 要求の `scope` ∩ 今の登録の範囲**（#627・#632）。"
                    + "**元の範囲の中でも、今の登録に無いものは黙って外す**（RFC 6749 §3.3 の MAY。ほかのグラントと同じ）が、"
                    + "**外すと何も残らないなら `invalid_scope` で、消費する前に断る**（RFC 6749 §5.2。要求を直して、同じ refresh_token でやり直せる）",
                    "RFC 6749 §6 / RFC 6749 §3.3 / RFC 6749 §5.2 / #627 / #632");

                r.Target("POST /token（grant_type=refresh_token。scope 付き。登録の scope を PUT で狭めた後）");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    r.Step("(1) scope を openid email にして登録し、openid email の refresh_token を受け取る");

                    (ClientRegistration reg, string uri, string rat, string refreshToken) =
                        await ClientRegistrationTests.RegisterAndGetRefreshTokenAsync(client, endpoint, token);

                    r.Step("(2) 登録の scope を openid に狭める（PUT）");

                    await ClientRegistrationTests.UpdateScopeAsync(client, reg, uri, rat, "openid");

                    r.Step("(3) (1) の refresh_token を、scope=email（元の範囲の中だが、今の登録に無い）で更新する");

                    JsonResponse refused = await client.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "refresh_token" },
                        { "refresh_token", refreshToken },
                        { "scope", "email" },
                        { "client_id", reg.ClientId },
                        { "client_secret", reg.ClientSecret }
                    });

                    r.VerifyEqual("HTTP 400", "400", ((int)refused.StatusCode).ToString());
                    r.VerifyEqual("invalid_scope（今の登録で絞ると何も残らない）", "invalid_scope", refused.Error ?? "（無い）");

                    r.Step("(4) 同じ refresh_token を、scope=openid email で更新する");

                    JsonResponse narrowed = await client.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "refresh_token" },
                        { "refresh_token", refreshToken },
                        { "scope", "openid email" },
                        { "client_id", reg.ClientId },
                        { "client_secret", reg.ClientSecret }
                    });

                    r.VerifyEqual("HTTP 200（(3) で消費していない）", "200", ((int)narrowed.StatusCode).ToString());
                    r.VerifyEqual("アクセス トークンの scope は openid（email は今の登録に無いので外す）", "openid",
                        string.Join(" ", Jwt.Scopes(Jwt.Payload(narrowed.AccessToken ?? ""))));
                    r.VerifyEqual("応答の scope は openid（要求と違うので返す。RFC 6749 §5.1）", "openid", narrowed.String("scope") ?? "（無い）");
                });

                r.Done();
            }
        }

        /// <summary>RT-627 の補助：scope を openid email にして登録し、openid email の refresh_token を受け取る</summary>
        /// <param name="client">登録の所有者でサインインした IdPClient</param>
        /// <param name="endpoint">registration_endpoint</param>
        /// <param name="token">管理 API のアクセス トークン</param>
        /// <returns>登録・管理の口・その鍵・refresh_token</returns>
        private static async Task<(ClientRegistration, string, string, string)> RegisterAndGetRefreshTokenAsync(
            IdPClient client, string endpoint, string token)
        {
            JsonResponse created = await DynamicClientRegistration.RegisterAsync(client, endpoint, token,
                ClientRegistrationTests.RefreshableMetadata(null, "openid email"));

            Assert.True((int)created.StatusCode == 201, "前提: 登録できること（" + (int)created.StatusCode + "）");

            ClientRegistration reg = new ClientRegistration()
            {
                ClientId = created.String("client_id"),
                ClientSecret = created.String("client_secret"),
                RedirectUri = UriA
            };

            AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                client, reg, "openid email", "state-627", "nonce-627", UriA);

            Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが取れること");

            JsonResponse tokens = await Flows.ExchangeCodeAsync(client, reg, authz.Code, UriA);
            string refreshToken = tokens.String("refresh_token");

            Assert.False(string.IsNullOrEmpty(refreshToken),
                "前提: refresh_token が取れること（error=" + (tokens.String("error") ?? "なし") + "）");

            Assert.True(Jwt.Scopes(Jwt.Payload(tokens.String("access_token"))).Contains("email"),
                "前提: 最初のアクセス トークンに email が載ること");

            return (reg, created.String("registration_client_uri"), created.String("registration_access_token"), refreshToken);
        }

        /// <summary>RT-627 の補助：登録の scope を置き換える（PUT は全置換なので、ほかの項目も入れる）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">登録</param>
        /// <param name="uri">registration_client_uri</param>
        /// <param name="rat">registration_access_token</param>
        /// <param name="scope">新しい scope</param>
        /// <returns>Task</returns>
        private static async Task UpdateScopeAsync(
            IdPClient client, ClientRegistration reg, string uri, string rat, string scope)
        {
            JsonResponse updated = await DynamicClientRegistration.UpdateAsync(client, uri, rat,
                ClientRegistrationTests.RefreshableMetadata(reg.ClientId, scope));

            Assert.True((int)updated.StatusCode == 200, "前提: 登録の scope を置き換えられること（" + (int)updated.StatusCode + "）");
            Assert.True(updated.String("scope") == scope, "前提: 登録の scope が " + scope + " になること");

            //  **PUT で秘密が変わったなら、それで認証する**（変わらなければ返らない）。
            if (!string.IsNullOrEmpty(updated.String("client_secret")))
            {
                reg.ClientSecret = updated.String("client_secret");
            }
        }

        /// <summary>RT-627 の補助：認可コードと更新を使う登録のメタデータ</summary>
        /// <param name="clientId">client_id（PUT のとき。登録のときは null）</param>
        /// <param name="scope">scope</param>
        /// <returns>JSON の文字列</returns>
        private static string RefreshableMetadata(string clientId, string scope)
        {
            Dictionary<string, object> metadata = new Dictionary<string, object>();

            if (clientId != null)
            {
                metadata.Add("client_id", clientId);
            }

            metadata.Add("redirect_uris", new string[] { UriA });
            metadata.Add("response_types", new string[] { "code" });
            metadata.Add("grant_types", new string[] { "authorization_code", "refresh_token" });
            metadata.Add("scope", scope);

            return JsonSerializer.Serialize(metadata);
        }

        #endregion

        #region RT-488.7

        /// <summary>RT-488.7 動的登録の口は、読めない本文・長い本文・長いパスで落ちない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48807_動的登録は読めない本文で落ちない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-488.7",
                    "**動的登録の口 : 型の違うメタデータ（`redirect_uris` が文字列・`grant_types` がオブジェクト）、JSON でない本文・閉じていない JSON・空の本文・配列の本文、70000 文字の本文、同じキーを 2 回持つ JSON、257 文字の `client_id` のパスで、500 にもリダイレクトにもならず、エラー応答の形で返す**",
                    "**読めない登録は `invalid_client_metadata` などで断る**（RFC 7591 §3.2.2）。**管理の口（`/register/{client_id}`）は、知らない `client_id` を 401 で断る**（RFC 7592 §2）。"
                    + "**`client_id` の列は 256 文字**なので、1 つ超える長さで引く（`mem` には列の幅が無い）。受けてよいかは見ない。",
                    "#488 / RFC 7591 §3.2.2 / RFC 7592 §2");

                r.Target("POST registration_endpoint（本文だけを変える）・GET registration_endpoint/{client_id}");

                await this.WithDcrAsync(admin, targetKey, async (client, endpoint, token, ctx) =>
                {
                    UnreadableInput u = new UnreadableInput(r, client.Target);
                    string redirect = JsonSerializer.Serialize(new string[] { UriA });

                    r.Step("(1) 読めない本文");

                    foreach (KeyValuePair<string, string> body in new Dictionary<string, string>()
                    {
                        { "redirect_uris が文字列", "{\"redirect_uris\":" + JsonSerializer.Serialize(UriA) + "}" },
                        { "grant_types がオブジェクト", "{\"redirect_uris\":" + redirect + ",\"grant_types\":{\"x\":1}}" },
                        { "token_endpoint_auth_method が配列", "{\"redirect_uris\":" + redirect + ",\"token_endpoint_auth_method\":[\"none\"]}" },
                        { "JSON でない本文", "redirect_uris=" + UriA },
                        { "閉じていない JSON", "{\"redirect_uris\":" + redirect },
                        { "空の本文", "" },
                        { "配列の本文", "[" + redirect + "]" },
                        { "NUL を含む client_name", "{\"redirect_uris\":" + redirect + ",\"client_name\":\"a\\u0000b\"}" },
                        { "同じキーを 2 回持つ JSON", "{\"redirect_uris\":" + redirect + ",\"redirect_uris\":" + redirect + "}" },
                        { "70000 文字の本文", "{\"redirect_uris\":" + redirect + ",\"client_name\":\"" + new string('a', 70000) + "\"}" }
                    })
                    {
                        JsonResponse res = await DynamicClientRegistration.RegisterAsync(client, endpoint, token, body.Value);
                        u.Add(body.Key, res);

                        //  **通ってしまった登録は消す**（受けてよいかは見ない。後のテストに残さない）。
                        if ((int)res.StatusCode == 201)
                        {
                            await DynamicClientRegistration.DeleteAsync(client,
                                res.String("registration_client_uri"), res.String("registration_access_token"));
                        }
                    }

                    r.Step("(2) 列の幅を超える client_id・NUL を含む client_id のパス");

                    //  **パスは、MPAS のコードに届く前に、サーバが断ることがある**（URL の長さ・NUL の上限）。
                    //    **そのときの 400 はサーバの応答で、エラー応答の形を求めない**（500・リダイレクトにならないことだけを見る）。
                    //    **どちらが返したかは、本文の先頭を観測に残して見分ける。**
                    foreach (KeyValuePair<string, string> path in new Dictionary<string, string>()
                    {
                        { "257 文字の client_id のパス", new string('a', 257) },
                        { "NUL を含む client_id のパス", "a%00b" }
                    })
                    {
                        JsonResponse res = await client.SendJsonBodyWithAuthorizationAsync(
                            System.Net.Http.HttpMethod.Get, endpoint.TrimEnd('/') + "/" + path.Value, null,
                            "Bearer e2e-no-such-token");

                        u.Add(path.Key, res, false);

                        string body = (res.Body ?? "").Replace("\r", " ").Replace("\n", " ");
                        r.Observe(path.Key + "：応答の本文の先頭", body.Length > 120 ? body.Substring(0, 120) : body);
                    }

                    u.Report("動的登録の口は、読めない本文で落ちない");
                });

                r.Done();
            }
        }

        #endregion

        /// <summary>管理 API を叩くための前提（使い捨ての利用者 2 人ぶん）</summary>
        private sealed class DcrContext
        {
            /// <summary>管理 API を叩くクライアントの client_id（利用者 A が持つ）</summary>
            public string ApiClientId { get; set; }

            /// <summary>その client_secret（出力しないこと）</summary>
            public string ApiClientSecret { get; set; }

            /// <summary>登録の所有者になる利用者（B）の名前</summary>
            public string OwnerName { get; set; }

            /// <summary>その パスワード（出力しないこと）</summary>
            public string Password { get; set; }
        }

        /// <summary>
        /// 使い捨ての利用者 2 人で、動的登録を叩ける状態を作って渡す
        /// </summary>
        /// <param name="admin">管理者のクライアント</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="body">測る本体（client / endpoint / access_token / 前提）</param>
        /// <param name="ownerRole">
        /// 所有者（B）のロール。**管理画面で行を読むテストは `Admin`**（画面が Admin 以上を要る。`RT-307.27`）
        /// </param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **利用者を 2 人使う。**
        ///
        /// | | 役 |
        /// |---|---|
        /// | **A** | **管理 API を叩くクライアントの持ち主。** 画面から、`scope` に専用 scope だけを登録する |
        /// | **B** | **登録の所有者。** ROPC の `username` / `password` で本人になる |
        ///
        /// **分けないと、A の管理クライアントと B の登録が、同じ利用者に混ざる** —
        /// **`Helper.GetClientIdByName` と管理画面が返すのは「所有者の先頭 1 件」**なので、
        /// **どちらを引くかが決まらない。**
        ///
        /// **#307 の段階 5-a-1 より前は、もっと硬く効いていた** —
        /// **B の登録が「2 件目」になって断られた**（**1 人 1 件だった**ため）。
        ///
        /// **A のクライアントは画面から登録する** — **動的登録では専用 scope を付けられない**
        /// （`RT-307.4` の (7)）。**配るのは、管理画面か構成ファイルからだけ**である。
        ///
        /// **終わったら両方の利用者を消す**（登録も一緒に消える）。
        /// </remarks>
        private async Task WithDcrAsync(
            IdPClient admin, string targetKey,
            Func<IdPClient, string, string, DcrContext, Task> body, string ownerRole = "User")
        {
            await admin.SignInAsAdministratorAsync();
            await UsersAdmin.SkipIfLockedDownAsync(admin);

            //  **ROPC と動的登録の両方が開いている配備でしか測れない。**
            await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "password");
            string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(admin);

            string suffix = Guid.NewGuid().ToString("N").Substring(0, 8);
            string apiOwner = "e2e_rt307_api_" + suffix;
            string owner = "e2e_rt307_own_" + suffix;
            string password = admin.Config.Get("TestUserPWD");

            Assert.True(ClientRegistrationTests.IsRedirect(await UsersAdmin.CreateAsync(
                admin, apiOwner, apiOwner + "@example.com", "Admin")),
                "前提: 管理 API 用の利用者を作れること");

            try
            {
                Assert.True(ClientRegistrationTests.IsRedirect(await UsersAdmin.CreateAsync(
                    admin, owner, owner + "@example.com", ownerRole)),
                    "前提: 登録の所有者になる利用者を作れること");

                try
                {
                    DcrContext ctx = new DcrContext()
                    {
                        OwnerName = owner,
                        Password = password
                    };

                    //  **A で、管理 API を叩くクライアントを登録する**（専用 scope 付き）。
                    using (IdPClient apiClient = this.Client(targetKey))
                    {
                        Assert.True(await apiClient.TrySignInAsync(apiOwner, password),
                            "前提: 管理 API 用の利用者でサインインできること");

                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(apiClient,
                                new Dictionary<string, string>()
                                {
                                    { "Scopes", DynamicClientRegistration.Scope },

                                    //  **`RT-307.6` が、`response_types` の絞りをここで測る。**
                                    //    **`redirect_uri` の照合が先に効く**ので、
                                    //    **両方の列に登録しておく必要がある。**
                                    { "RedirectUriCode", UriA },
                                    { "RedirectUriToken", UriB },
                                    { "ResponseTypes", "code" },

                                    //  **`RT-307.7` が、`grant_types` の絞りをここで測る。**
                                    //    **`password` だけを登録する**（ROPC で使う）。
                                    //    **`authorization_code` は登録しない。**
                                    { "GrantTypes", "password" }
                                });

                        Assert.False(string.IsNullOrEmpty(registered.ClientId),
                            "前提: 管理 API 用のクライアントを登録できること");

                        ctx.ApiClientId = registered.ClientId;
                        ctx.ApiClientSecret = registered.ClientSecret;
                    }

                    //  **B の資格で、専用 scope のアクセス トークンを取る。**
                    using (IdPClient client = this.Client(targetKey))
                    {
                        JsonResponse token = await DynamicClientRegistration.TokenAsync(
                            client, ctx.ApiClientId, ctx.ApiClientSecret, owner, password);

                        string accessToken = token.String("access_token");

                        Assert.False(string.IsNullOrEmpty(accessToken),
                            "前提: 専用 scope のアクセス トークンが取れること"
                            + "（error=" + (token.String("error") ?? "なし") + "）");

                        //  **B でサインインしておく**（認可エンドポイントを通るテストがある）。
                        Assert.True(await client.TrySignInAsync(owner, password),
                            "前提: 所有者の利用者でサインインできること");

                        await body(client, endpoint, accessToken, ctx);
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, owner);
                }
            }
            finally
            {
                await UsersAdmin.DeleteByUserNameAsync(admin, apiOwner);
            }
        }

        /// <summary>client_assertion だけを添えたフォームを作る（#307 の段階 3）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="items">フォームの中身</param>
        /// <returns>フォーム</returns>
        /// <remarks>
        /// **署名鍵は、登録した `jwks` と対になる構成ファイルの鍵**
        /// （`SpRp_RsaPfxFilePath`）。**`aud` は issuer**（RFC 10070 §4。#398）。
        /// </remarks>
        private static Dictionary<string, string> WithClientAssertion(
            IdPClient client, string clientId, IDictionary<string, string> items)
        {
            long now = System.DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> payload = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", client.Issuer() },
                { "jti", System.Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };

            return new Dictionary<string, string>(items)
            {
                { "client_assertion", JwsSigner.SignRS256(client, payload) },
                { "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" }
            };
        }

        /// <summary>登録が `400` ＋ `invalid_client_metadata` で断られることを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="endpoint">registration_endpoint</param>
        /// <param name="token">専用 scope のアクセス トークン</param>
        /// <param name="metadata">送るメタデータ</param>
        /// <param name="why">読み手向けの理由</param>
        /// <returns>Task</returns>
        private async Task VerifyRegistrationErrorAsync(
            TestReport r, IdPClient client, string endpoint, string token,
            string metadata, string why)
        {
            JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token, metadata);

            r.VerifyEqual("HTTP の状態は 400（" + why + "）",
                "400", ((int)res.StatusCode).ToString());

            r.VerifyEqual("error は invalid_client_metadata",
                "invalid_client_metadata", res.String("error") ?? "（無い）");

            r.Observe("error_description", res.String("error_description") ?? "（無い）");
        }

        /// <summary>statement の `software_id`（#307 の段階 4）</summary>
        private const string SoftwareId = "e2e-rt307-software";

        /// <summary>
        /// `software_statement` の発行者（`test.ps1` が渡す。無ければ空）（#307 の段階 4）
        /// </summary>
        /// <returns>iss</returns>
        /// <remarks>
        /// **サイトへ渡した値と、必ず同じ値を使う** —
        /// **テスト側で別に持つと、設定を替えたときに食い違う。**
        /// **`MtlsTests.SkipIfNoMtls` と同じ作法**（しるしの環境変数で判定する）。
        /// </remarks>
        private static string SoftwareStatementIssuer()
        {
            return Environment.GetEnvironmentVariable("MPAS_SOFTWARE_STATEMENT_ISS") ?? "";
        }

        /// <summary>発行者が設定されていない配備では Skip する（#307 の段階 4）</summary>
        private static void SkipIfNoSoftwareStatement()
        {
            Skip.If(string.IsNullOrEmpty(ClientRegistrationTests.SoftwareStatementIssuer()),
                "この配備は software_statement の発行者を設定していません"
                + "（test.ps1 -Launch が、SpRp_RsaPfxFilePath と対の .cer を渡す。#307 の段階 4）。");
        }

        /// <summary>statement の最小のクレーム（#307 の段階 4）</summary>
        /// <returns>クレーム</returns>
        /// <remarks>
        /// **`iss` は必須**（RFC 7591 §2.3）。**`exp` / `aud` は入れない**
        /// （**任意**であり、**入れないときに通ること**も測る）。
        /// **`software_id` / `software_version` は、statement だけが主張する項目**として使う。
        /// </remarks>
        private static Dictionary<string, object> StatementClaims()
        {
            return new Dictionary<string, object>()
            {
                { "iss", ClientRegistrationTests.SoftwareStatementIssuer() },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                { "software_id", ClientRegistrationTests.SoftwareId },
                { "software_version", "1.0.0" }
            };
        }

        /// <summary>署名を 1 文字だけ変える（#307 の段階 4）</summary>
        /// <param name="jws">JWS（コンパクト形式）</param>
        /// <returns>署名が合わなくなった JWS</returns>
        /// <remarks>
        /// **形は壊さない**（3 つに分かれたまま、Base64URL のまま）。
        /// **「読めるが、署名が合わない」**ことだけを作る。
        ///
        /// > **変えるのは、署名の 1 文字目である。**
        /// > **末尾では壊れない** — **RS256 の署名は 256 バイト ＝ Base64URL で 342 文字**で、
        /// > **2048 ビットを 6 ビットずつに切ると 341 文字 ＋ 2 ビット**になる。
        /// > **最後の 1 文字が持つ実データは 2 ビットだけ**で、**残り 4 ビットは詰め物**なので、
        /// > **そこを変えても、復号したバイト列は同じ**になる（最初はそれで取り逃していた）。
        /// </remarks>
        private static string Tamper(string jws)
        {
            int at = jws.LastIndexOf('.');
            char first = jws[at + 1];

            return jws.Substring(0, at + 1)
                + ((first == 'A') ? 'B' : 'A')
                + jws.Substring(at + 2);
        }

        /// <summary>statement の誤りで、登録が断られることを確かめる（#307 の段階 4）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient</param>
        /// <param name="endpoint">registration_endpoint</param>
        /// <param name="token">専用 scope のアクセス トークン</param>
        /// <param name="statement">送る software_statement</param>
        /// <param name="expectedError">期待する error</param>
        /// <param name="why">読み手向けの理由</param>
        /// <returns>Task</returns>
        private async Task VerifyStatementErrorAsync(
            TestReport r, IdPClient client, string endpoint, string token,
            string statement, string expectedError, string why)
        {
            JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                client, endpoint, token,
                "{\"redirect_uris\":[\"" + UriA + "\"],"
                + "\"software_statement\":\"" + statement + "\"}");

            r.VerifyEqual("HTTP の状態は 400（" + why + "）",
                "400", ((int)res.StatusCode).ToString());

            r.VerifyEqual("error は " + expectedError,
                expectedError, res.String("error") ?? "（無い）");

            r.Observe("error_description", res.String("error_description") ?? "（無い）");
        }

        /// <summary>リダイレクトか（UsersAdmin の作成が成功したか）</summary>
        /// <param name="res">応答</param>
        /// <returns>リダイレクトなら true</returns>
        private static bool IsRedirect(System.Net.Http.HttpResponseMessage res)
        {
            return res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther;
        }

        #endregion
    }
}
