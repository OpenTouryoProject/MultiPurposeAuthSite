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
//* クラス名        ：AuthorizationCoverageTests
//* クラス日本語名  ：RT-648 画面と登録の認可（ロール・権限の無い項目）と、鍵の暗号化の alg
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規（#648）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-648 **画面と登録の認可を測る**（#648。OWASP ASVS 5.0.0 の 8.2.1・8.2.3・11.3.1）。
    /// </summary>
    /// <remarks>
    /// **#599 で、両版のコントローラを読んで認可の抜けが無いことを確かめたが、テストで測っていなかった分**である
    /// （`ANALYSIS-IdP.threat.md` の `THR-ASVS-8.2.1`・`8.2.3`・`11.3.1`）。
    ///
    /// | | 測ること |
    /// |---|---|
    /// | `RT-648.1` | 発行者の管理画面（`/SoftwareStatementAdmin`）は、`SystemAdmin` でなければ開かず、作れない |
    /// | `RT-648.2` | クライアントの登録の画面（`/Manage/*Saml2OAuth2Data*`）は、`User` のロールだけの利用者では開かず、登録も削除もできない |
    /// | `RT-648.3` | 動的登録の `POST`・`PUT` に登録種別（`client_mode`）を足しても、`normal` のまま |
    /// | `RT-648.4` | 登録の画面の POST に、欄の無い項目（所有者・管理のトークンのハッシュ・EC の鍵）を足しても受けない |
    /// | `RT-648.5` | JWE の鍵の暗号化に RSA1_5（RSAES-PKCS1-v1_5）を広告しない |
    ///
    /// **認可の規則は `ANALYSIS-IdP.configuration.md` 6 節。**
    /// </remarks>
    public class AuthorizationCoverageTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthorizationCoverageTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>リダイレクトか</summary>
        /// <param name="res">応答</param>
        /// <returns>302 / 303 なら true</returns>
        private static bool IsRedirect(HttpResponseMessage res)
        {
            return res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther;
        }

        /// <summary>サインインしている利用者の、偽造防止のトークンを取る（開ける画面から）</summary>
        /// <param name="client">IdPClient（サインイン済み）</param>
        /// <returns>トークン</returns>
        /// <remarks>
        /// **開けない画面のトークンは取れない**ので、**その利用者が開ける `/Manage/Index`**（レイアウトのサインアウトの form）から取る。
        /// **トークンは画面ごとではなく、利用者と Cookie に結び付く**（両版）ので、**ほかの画面の POST にも使える** —
        /// **門番を外した版で、偽造防止の確かめに先に断られて「通った」ことにならない**。
        /// </remarks>
        private static async Task<string> AntiforgeryOfAsync(IdPClient client)
        {
            string body = await client.GetStringAsync("/Manage/Index");
            string token = Html.Antiforgery(body);

            Assert.False(string.IsNullOrEmpty(token), "前提: /Manage/Index から偽造防止のトークンを取れること");

            return token;
        }

        #region RT-648.1

        /// <summary>RT-648.1 発行者の管理画面は、SystemAdmin でなければ開かず、作れない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64801_発行者の管理画面はSystemAdminでなければ開かず作れない(string targetKey)
        {
            //  **管理者と、そうでない利用者を、別の Cookie の入れ物で測る**（RT-292.3 と同じ）。
            using (IdPClient admin = this.Client(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();
                await SoftwareStatementAdmin.SkipIfLockedDownAsync(admin);

                TestReport r = this.Report("RT-648.1",
                    "発行者（`software_statement` の発行者）の管理画面は、`SystemAdmin` でなければ開かず、作れない",
                    "**発行者の登録は配備全体のもの**（動的登録で受ける `software_statement` の鍵と、与える上限）なので、"
                    + "**`SystemAdmin` だけが編める**（`UsersAdmin`・`RolesAdmin`・`IdFederationAdmin` と同じ門番）。"
                    + "**雛形のテスト利用者は `User`・`Admin` しか持たない**ので、その利用者で、"
                    + "**一覧・作成の画面が開かないこと**と、**作成の POST で行ができないこと**を測る。"
                    + "**作れないことは、同じ鍵で管理者が作れること**で確かめる（できていれば、管理者の作成は同じ鍵で断られる）。",
                    "OWASP ASVS 5.0.0 8.2.1 / ANALYSIS-IdP.configuration.md 6 節 / #648");

                r.Target("GET /SoftwareStatementAdmin・/SoftwareStatementAdmin/Create、POST /SoftwareStatementAdmin/Create（テスト利用者）");

                string key = "e2e_rt648_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string issuer = "https://e2e-rt648.example.com/" + targetKey;

                try
                {
                    r.Step("(1) テスト利用者でサインインする（管理者とは別の入れ物）");

                    await client.SignInAsync();

                    bool signedIn = client.IsSignedIn;

                    r.Verify("テスト利用者でサインインできている", signedIn,
                        "サインインしている", signedIn ? "している" : "**していない**");

                    Assert.True(signedIn, "前提: テスト利用者でサインインできること");

                    r.Step("(2) 一覧と作成の画面を開く");

                    HttpResponseMessage index = await SoftwareStatementAdmin.IndexAsync(client);
                    string indexBody = await index.Content.ReadAsStringAsync();
                    bool indexOpened = 0 <= (indexBody ?? "").IndexOf("/SoftwareStatementAdmin/Create");

                    r.Verify("**一覧が開かない**", !indexOpened,
                        "開かない", indexOpened ? "**開いた**" : "開かない");

                    HttpResponseMessage create = await client.GetAsync("/SoftwareStatementAdmin/Create");
                    string createBody = await create.Content.ReadAsStringAsync();
                    bool createOpened = Html.HasField(createBody, "IssuerKey");

                    r.Verify("**作成の画面が開かない**", !createOpened,
                        "開かない", createOpened ? "**開いた**" : "開かない");

                    r.Observe("断り方", "一覧 HTTP " + (int)index.StatusCode + "・作成 HTTP " + (int)create.StatusCode,
                        "**門番は例外を投げる**ので、エラー画面になる（`UsersAdmin` と同じ振る舞い）。");

                    r.Step("(3) 作成の POST を送る（偽造防止のトークンは、開ける画面から取る）");

                    HttpResponseMessage posted = await client.PostFormAsync("/SoftwareStatementAdmin/Create",
                        new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", await AuthorizationCoverageTests.AntiforgeryOfAsync(client) },
                            { "IssuerKey", key },
                            { "Enabled", "true" },
                            { "DisplayName", key },
                            { "Issuer", issuer },
                            { "Alg", "RS256" },
                            { "CerFilePath", admin.Config.X509Path("SHA256RSA_Server.cer") }
                        });

                    r.Observe("POST の応答", "HTTP " + (int)posted.StatusCode, "");

                    r.Step("(4) 管理者が、同じ鍵で作る");

                    HttpResponseMessage created = await SoftwareStatementAdmin.CreateAsync(admin, key, issuer,
                        new Dictionary<string, string>()
                        {
                            { "CerFilePath", admin.Config.X509Path("SHA256RSA_Server.cer") }
                        });

                    bool adminCreated = AuthorizationCoverageTests.IsRedirect(created);

                    r.Verify("**管理者は同じ鍵で作れる**（テスト利用者の POST で、行ができていない）", adminCreated,
                        "作れる（一覧へ戻る）", adminCreated ? "作れる" : "**作れない**（HTTP " + (int)created.StatusCode + "）");

                    string adminIndex = await (await SoftwareStatementAdmin.IndexAsync(admin)).Content.ReadAsStringAsync();

                    r.Verify("管理者の一覧に、その行が在る（管理者なら開け、作れる）",
                        SoftwareStatementAdmin.Contains(adminIndex, key),
                        "在る", SoftwareStatementAdmin.Contains(adminIndex, key) ? "在る" : "**無い**");
                }
                finally
                {
                    await SoftwareStatementAdmin.DeleteAsync(admin, key);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-648.2

        /// <summary>RT-648.2 クライアントの登録の画面は、User のロールだけの利用者では開かず、登録も削除もできない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64802_クライアントの登録の画面はUserのロールだけでは開かず登録も削除もできない(string targetKey)
        {
            await using (ThrowawayUser user = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_rt648_"))
            using (IdPClient owner = this.Client(targetKey))
            using (IdPClient client = user.Client())
            {
                TestReport r = this.Report("RT-648.2",
                    "クライアントの登録の画面は、`User` のロールだけの利用者では開かず、登録も削除もできない",
                    "**クライアントの登録の画面は `SystemAdmin`・`Admin` のロールに限る**（`[Authorize(Roles = Const.Role_SystemAdminOrAdmin)]`）。"
                    + "**一覧・作成（GET・POST）・削除のすべてのアクションに門番がある**ので、"
                    + "**`User` のロールだけの使い捨ての利用者**で、**一覧と作成の画面が開かないこと**、"
                    + "**作成の POST で登録ができないこと**（同じ `client_id` で、`Admin` のテスト利用者が作れること）、"
                    + "**削除の POST で、ほかの利用者の登録が消えないこと**を測る。",
                    "OWASP ASVS 5.0.0 8.2.1 / ANALYSIS-IdP.configuration.md 6 節 / #648");

                r.Target("GET /Manage/Saml2OAuth2DataList・/Manage/AddSaml2OAuth2Data、POST /Manage/AddSaml2OAuth2Data・/Manage/RemoveSaml2OAuth2Data（User のロールだけ）");

                await owner.SignInAsync();

                //  **`Admin` のテスト利用者で、登録の画面が開く配備でしか測れない**（`CanEditSaml2OAuth2Data`・`EnableEditingOfUserAttribute`）。
                string ownerList = await owner.GetStringAsync("/Manage/Saml2OAuth2DataList");
                Skip.IfNot(0 <= (ownerList ?? "").IndexOf("AddSaml2OAuth2Data"),
                    "クライアントの登録の画面が開きません（CanEditSaml2OAuth2Data と EnableEditingOfUserAttribute を確認）。");

                string victimId = "";
                string probeId = Guid.NewGuid().ToString("N");

                try
                {
                    r.Step("(1) テスト利用者（Admin）が、消されてはならない登録を 1 件作る");

                    victimId = await ManageClientRegistration.RegisterAsync(owner);

                    Assert.False(string.IsNullOrEmpty(victimId), "前提: テスト利用者がクライアントを登録できること");

                    r.Step("(2) User のロールだけの利用者でサインインし、一覧と作成の画面を開く");

                    await client.SignInAsync();

                    Assert.True(client.IsSignedIn, "前提: 使い捨ての利用者でサインインできること");

                    HttpResponseMessage list = await client.GetAsync("/Manage/Saml2OAuth2DataList");
                    string listBody = await list.Content.ReadAsStringAsync();
                    bool listOpened = 0 <= (listBody ?? "").IndexOf("AddSaml2OAuth2Data");

                    r.Verify("**一覧が開かない**", !listOpened,
                        "開かない", listOpened ? "**開いた**" : "開かない");

                    HttpResponseMessage add = await client.GetAsync("/Manage/AddSaml2OAuth2Data");
                    string addBody = await add.Content.ReadAsStringAsync();
                    bool addOpened = Html.HasField(addBody, "ClientID");

                    r.Verify("**作成の画面が開かない**", !addOpened,
                        "開かない", addOpened ? "**開いた**" : "開かない");

                    r.Observe("断り方", "一覧 HTTP " + (int)list.StatusCode + "・作成 HTTP " + (int)add.StatusCode,
                        "**ロールの門番**（`[Authorize(Roles = …)]`）は、net10.0 版では拒否の画面へ、net48 版ではサインインの画面へ送る。");

                    string token = await AuthorizationCoverageTests.AntiforgeryOfAsync(client);

                    r.Step("(3) 作成の POST を送る（client_id を決めて）");

                    HttpResponseMessage posted = await client.PostFormAsync("/Manage/AddSaml2OAuth2Data",
                        new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", token },
                            { "ClientID", probeId },
                            { "ClientSecret", "e2e-rt648-secret-" + probeId },
                            { "RedirectUriCode", "https://rp.e2e.example/rt648/callback" },
                            { "ClientMode", "normal" },
                            { "submit.Add", "x" }
                        });

                    r.Observe("作成の POST の応答", "HTTP " + (int)posted.StatusCode, "");

                    r.Step("(4) 削除の POST を、テスト利用者の登録に送る");

                    HttpResponseMessage removed = await client.PostFormAsync("/Manage/RemoveSaml2OAuth2Data",
                        new Dictionary<string, string>()
                        {
                            { "__RequestVerificationToken", token },
                            { "clientId", victimId }
                        });

                    r.Observe("削除の POST の応答", "HTTP " + (int)removed.StatusCode,
                        "**削除は所有者でも照合する**（`GetByOwnerAndClientID`）ので、門番を外しても、ほかの利用者の登録は消えない。"
                        + "**ここで測るのは、門番と所有者の照合の両方を合わせた結果**である。");

                    List<string> ownerIds = await ManageClientRegistration.ListAsync(owner);

                    r.Verify("**テスト利用者の登録が残る**", ownerIds.Contains(victimId),
                        "残る", ownerIds.Contains(victimId) ? "残る" : "**消えた**");

                    r.Step("(5) テスト利用者が、(3) と同じ client_id で作る");

                    (string ClientId, string ClientSecret) again =
                        await ManageClientRegistration.RegisterWithSecretAsync(owner,
                            new Dictionary<string, string>() { { "ClientID", probeId } });

                    ownerIds = await ManageClientRegistration.ListAsync(owner);

                    r.Verify("**同じ client_id で作れる**（(3) の POST で、登録ができていない）", ownerIds.Contains(probeId),
                        "作れる", ownerIds.Contains(probeId) ? "作れる" : "**作れない**（その client_id は既に在る）");
                }
                finally
                {
                    if (!string.IsNullOrEmpty(victimId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(owner, victimId);
                    }

                    await ManageClientRegistration.RemoveOneAsync(owner, probeId);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-648.3・.4

        /// <summary>`Admin` のロールの使い捨ての利用者を作り、サインインした IdPClient で本体を回す（終わったら消す）</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="prefix">利用者名の接頭辞</param>
        /// <param name="body">本体（管理者の IdPClient・使い捨ての利用者の IdPClient）</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **クライアントの登録の画面は `Admin` 以上でなければ開かない**（`ThrowawayUser` は `User` のロールで作る）。
        /// **共有のテスト利用者の登録に触らない**ために、登録の持ち主を使い捨てにする。
        /// </remarks>
        private async Task WithAdminOwnerAsync(string targetKey, string prefix, Func<IdPClient, IdPClient, Task> body)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = prefix + Guid.NewGuid().ToString("N").Substring(0, 8);

                Assert.True(AuthorizationCoverageTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "Admin")),
                    "前提: Admin のロールの利用者を作れること");

                try
                {
                    using (IdPClient owner = this.Client(targetKey))
                    {
                        Assert.True(await owner.TrySignInAsync(name, admin.Config.Get("TestUserPWD")),
                            "前提: 使い捨ての利用者でサインインできること");

                        await body(admin, owner);
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }
            }
        }

        /// <summary>登録の画面の、登録種別の値を読む</summary>
        /// <param name="owner">IdPClient（登録の持ち主）</param>
        /// <param name="clientId">client_id</param>
        /// <returns>ClientMode の値</returns>
        private static async Task<string> ClientModeOnScreenAsync(IdPClient owner, string clientId)
        {
            Dictionary<string, string> form = ManageClientRegistration.Harvest(
                await ManageClientRegistration.OpenEditAsync(owner, clientId));

            return ManageClientRegistration.Value(form, "ClientMode") ?? "（無い）";
        }

        /// <summary>RT-648.3 動的登録の POST・PUT に登録種別を足しても、normal のまま</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64803_動的登録の要求に登録種別を足してもnormalのまま(string targetKey)
        {
            TestReport r = this.Report("RT-648.3",
                "動的登録の `POST`・`PUT` に登録種別（`client_mode`）を足しても、登録種別は `normal` のまま",
                "**登録種別（normal・fapi1・fapi2・fapi_ciba）は、AS がクライアントに課すプロファイル**であり、"
                + "**RP が自分で選ぶ項目ではない**（RFC 7591 §2 のメタデータにも無い）。"
                + "**動的登録は `normal` に決め、`PUT` は今の登録種別を変えない**（FAPI の登録に上げるのも下げるのも、管理画面から）。"
                + "**要求に `client_mode` を足しても、登録の画面で見る登録種別が `normal` のままであること**を測る。",
                "OWASP ASVS 5.0.0 8.2.3 / RFC 7591 §2 / ANALYSIS-IdP.configuration.md 6 節 / #648");

            r.Target("POST registration_endpoint（client_mode=fapi2）→ PUT registration_client_uri（client_mode=fapi2）→ GET /Manage/AddSaml2OAuth2Data?clientId=…");

            const string redirectUri = "https://rp.e2e.example/rt648/callback";

            await this.WithAdminOwnerAsync(targetKey, "e2e_rt6483_", async (admin, owner) =>
            {
                r.Step("(1) client_mode=fapi2 を足して登録する");

                JsonResponse created = await DynamicClientRegistration.RegisterOwnedAsync(owner,
                    "{\"redirect_uris\":[\"" + redirectUri + "\"],\"client_mode\":\"fapi2\"}");

                r.VerifyEqual("登録できる（知らないメタデータは無視する。RFC 7591 §2）", "201", ((int)created.StatusCode).ToString());

                string clientId = created.String("client_id");

                Assert.False(string.IsNullOrEmpty(clientId), "前提: client_id が返ること");

                r.VerifyEqual("**登録種別は normal**", "normal", await AuthorizationCoverageTests.ClientModeOnScreenAsync(owner, clientId));

                r.Verify("応答に client_mode を返さない",
                    string.IsNullOrEmpty(created.String("client_mode")),
                    "返さない", created.String("client_mode") ?? "返さない");

                r.Step("(2) client_mode=fapi2 を足して PUT する");

                JsonResponse updated = await DynamicClientRegistration.UpdateAsync(owner,
                    created.String("registration_client_uri"), created.String("registration_access_token"),
                    "{\"client_id\":\"" + clientId + "\",\"redirect_uris\":[\"" + redirectUri + "\"],\"client_mode\":\"fapi2\"}");

                r.VerifyEqual("PUT は 200", "200", ((int)updated.StatusCode).ToString());

                r.VerifyEqual("**登録種別は normal のまま**", "normal", await AuthorizationCoverageTests.ClientModeOnScreenAsync(owner, clientId));
            });

            r.Done();
        }

        /// <summary>RT-648.4 クライアントの登録の画面の POST に、欄の無い項目を足しても受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64804_登録の画面のPOSTに欄の無い項目を足しても受けない(string targetKey)
        {
            TestReport r = this.Report("RT-648.4",
                "クライアントの登録の画面の POST に、画面に欄の無い項目（所有者・`registration_access_token` のハッシュ・EC の公開鍵）を足しても受けない",
                "**画面は、サインインしている利用者が自分の登録を作る口**であり、"
                + "**所有者（`OwnerUserId`）はサーバの側で決め**、**`registration_access_token` は動的登録だけが作り**、"
                + "**EC の公開鍵は動的登録の `jwks` か構成ファイルからだけ入る**（画面に欄が無い。`RT-307.28`）。"
                + "**以前は、作成の POST に足したハッシュと EC の鍵を、そのまま保管した** — 自分で決めたトークンで、"
                + "**動的登録を通らずに、その登録の管理の API（RFC 7592）を使えた**（#648）。"
                + "**`sector_identifier_uri`・`request_uris` は `RT-364.*`・`RT-374.*` が測る。**",
                "OWASP ASVS 5.0.0 8.2.3 / RFC 7592 §2.1・§5 / ANALYSIS-IdP.configuration.md 6 節 / #648");

            r.Target("POST /Manage/AddSaml2OAuth2Data（OwnerUserId・RegistrationAccessToken・JwkECDsaPublickey を足す）→ 一覧・GET registration_client_uri・POST /token（ES256 の client_assertion）");

            await this.WithAdminOwnerAsync(targetKey, "e2e_rt6484_", async (admin, owner) =>
            {
                string endpoint = await DynamicClientRegistration.SkipIfNotSupportedAsync(owner);

                //  **所有者を偽る先**：ほかの利用者の Id（作って、一覧から引く）。
                string victimName = "e2e_rt6484v_" + Guid.NewGuid().ToString("N").Substring(0, 8);

                Assert.True(AuthorizationCoverageTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, victimName, victimName + "@example.com", "User")),
                    "前提: ほかの利用者を作れること");

                string clientId = "";

                try
                {
                    string victimId = UsersAdmin.FindId(
                        await (await UsersAdmin.IndexAsync(admin)).Content.ReadAsStringAsync(), victimName);

                    Assert.False(string.IsNullOrEmpty(victimId), "前提: ほかの利用者の Id を引けること");

                    //  **自分で決めたトークンと、そのハッシュ**（`ClientRegistrationProvider.Hash` と同じ形。SHA-256 の Base64）。
                    string chosenToken = "e2e-rt648-" + Guid.NewGuid().ToString("N");
                    string chosenHash;

                    using (System.Security.Cryptography.SHA256 sha256 = System.Security.Cryptography.SHA256.Create())
                    {
                        chosenHash = Convert.ToBase64String(sha256.ComputeHash(System.Text.Encoding.UTF8.GetBytes(chosenToken)));
                    }

                    r.Step("(1) 作成の POST に、欄の無い 3 項目を足す");

                    (string ClientId, string ClientSecret) registered =
                        await ManageClientRegistration.RegisterWithSecretAsync(owner, new Dictionary<string, string>()
                        {
                            { "GrantTypes", "client_credentials" },
                            { "TokenEndpointAuthMethod", "private_key_jwt" },
                            { "OwnerUserId", victimId },
                            { "RegistrationAccessToken", chosenHash },
                            { "JwkECDsaPublickey", Base64Url.Encode(System.Text.Encoding.UTF8.GetBytes(JwsSigner.PublicEcJwk(owner))) }
                        });

                    clientId = registered.ClientId;

                    Assert.False(string.IsNullOrEmpty(registered.ClientId), "前提: 登録できること");

                    List<string> ids = await ManageClientRegistration.ListAsync(owner);

                    r.Verify("**所有者は、サインインしている利用者のまま**（その利用者の一覧に在る）", ids.Contains(registered.ClientId),
                        "在る", ids.Contains(registered.ClientId) ? "在る" : "**無い**（ほかの利用者の物になった）");

                    r.Step("(2) 自分で決めたトークンで、管理の API（RFC 7592 の GET）を呼ぶ");

                    JsonResponse read = await DynamicClientRegistration.ReadAsync(owner,
                        endpoint.TrimEnd('/') + "/" + registered.ClientId, chosenToken);

                    r.VerifyEqual("**HTTP の状態は 401**（その登録に、管理のトークンは無い）", "401", ((int)read.StatusCode).ToString());

                    r.Step("(3) EC の鍵で署名した client_assertion で、client_credentials を引き換える");

                    JsonResponse token = await owner.TokenAsync(new Dictionary<string, string>()
                    {
                        { "grant_type", "client_credentials" },
                        { "client_id", registered.ClientId },
                        { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                        { "client_assertion", owner.ClientAssertion(registered.ClientId, "ES256") }
                    });

                    r.VerifyEqual("**error は invalid_client**（EC の鍵は登録されていない）", "invalid_client", token.Error ?? "（無い）");
                    r.Verify("access_token を出さない", string.IsNullOrEmpty(token.AccessToken),
                        "出さない", string.IsNullOrEmpty(token.AccessToken) ? "出さない" : "**出した**");
                }
                finally
                {
                    //  **途中で落ちても、作った登録を残さない**（別モデルのレビューの指摘）。
                    if (!string.IsNullOrEmpty(clientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(owner, clientId);
                    }

                    await UsersAdmin.DeleteByUserNameAsync(admin, victimName);
                }
            });

            r.Done();
        }

        #endregion

        #region RT-648.5

        /// <summary>RT-648.5 JWE の鍵の暗号化に RSA1_5 を広告しない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64805_JWEの鍵の暗号化にRSA1_5を広告しない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-648.5",
                    "JWE の鍵の暗号化に、RSA1_5（RSAES-PKCS1-v1_5）を広告しない",
                    "**ASVS 5.0.0 の付録 C は、RSA-PKCS#1 v1.5 による鍵の暗号化を禁じる**（Bleichenbacher 型の攻撃。RFC 8725 §3.2 も避けるよう求める）。"
                    + "**MPAS の JWE は id_token の暗号化だけで、鍵の暗号化は RSA-OAEP**（Open棟梁 の `JWE_RsaOaepAesGcm`）、"
                    + "**登録で alg を選べない**ので、**広告する一覧が、暗号化に使う alg の全部**である。"
                    + "**一覧に RSA1_5 が無く、RSA-OAEP だけであること**を測る。",
                    "OWASP ASVS 5.0.0 11.3.1・Appendix C / OIDC Discovery 1.0 §3 / #648");

                r.Target("GET /.well-known/openid-configuration");

                JsonResponse discovery = await client.GetJsonAsync("/.well-known/openid-configuration");

                Assert.True(discovery.StatusCode == HttpStatusCode.OK, "前提: Discovery を引けること");

                string[] algs = discovery.Strings("id_token_encryption_alg_values_supported") ?? new string[0];

                r.Verify("**`id_token_encryption_alg_values_supported` に RSA1_5 が無い**",
                    !algs.Contains("RSA1_5"),
                    "無い", algs.Contains("RSA1_5") ? "**在る**" : "無い");

                r.Verify("`id_token_encryption_alg_values_supported` は RSA-OAEP だけ",
                    algs.Length == 1 && algs[0] == "RSA-OAEP",
                    "RSA-OAEP", string.Join(" ", algs));

                string[] otherLists = new string[]
                {
                    "userinfo_encryption_alg_values_supported",
                    "request_object_encryption_alg_values_supported",
                    "authorization_encryption_alg_values_supported",
                    "introspection_encryption_alg_values_supported"
                };

                foreach (string name in otherLists)
                {
                    string[] values = discovery.Strings(name) ?? new string[0];

                    r.Verify("`" + name + "` に RSA1_5 が無い",
                        !values.Contains("RSA1_5"),
                        "無い", values.Contains("RSA1_5") ? "**在る**" : (values.Length == 0 ? "無い（広告しない）" : string.Join(" ", values)));
                }

                r.Done();
            }
        }

        #endregion
    }
}
