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
//* クラス名        ：ClientTokenSubjectTests
//* クラス日本語名  ：RT-544 利用者の関わらないトークンを、資源の側で利用者のトークンとして扱わない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#544）
//*  2026/12/19  玄人 幸道         RT-544.3（JWT Bearer のトークン）を足した（#586）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-544. client_credentials・JWT Bearer のトークンを、資源の側（`/userinfo`）で利用者のトークンとして扱わない（#544・#586）。
    /// </summary>
    /// <remarks>
    /// **client_credentials のトークンの `sub` は、クライアントの識別の名前**（管理画面で登録したクライアントでは、所有者の利用者名）である。
    /// **利用者名は利用者が決められる**ので、**ほかの利用者の `Users.Id` と同じ文字列にできる。**
    /// **以前は、資源の側が `sub` をまず利用者として引いた**ので、そのクライアントのトークンで、ほかの利用者の値を `/userinfo` で受け取れた（RFC 9700 §4.15.1）。
    /// **利用者の関わらないトークンに印（`urn:mpas:client_token`）を書き、資源の側は印があれば利用者を引かない。**
    /// </remarks>
    public class ClientTokenSubjectTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ClientTokenSubjectTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-544.1 利用者名をほかの利用者の Users.Id にした利用者のクライアントの client_credentials のトークンで、その利用者の値を受け取れない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54401_クライアントのトークンでほかの利用者の値を受け取れない(string targetKey)
        {
            //  **なりすまされる利用者**（A）。
            await using ThrowawayUser victim = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_victim_");

            string victimId = await ClientTokenSubjectTests.CreateImpersonatorAsync(this, targetKey, victim.UserName);

            try
            {
                using (IdPClient attacker = await this.SignedInClientAsync(targetKey, victimId))
                {
                    TestReport r = this.Report("RT-544.1",
                        "利用者名をほかの利用者の Users.Id にした利用者のクライアントで、client_credentials のトークンを取って /userinfo を呼んでも、その利用者の値は返らない",
                        "**client_credentials のトークンの sub は、クライアントの識別の名前（所有者の利用者名）**で、ほかの利用者の `Users.Id` と同じ文字列にできる。"
                        + "**以前は、資源の側が sub をまず利用者として引き、その利用者の値（メアドなど）を返した。**"
                        + "**利用者の関わらないトークンを、資源の側で利用者のトークンと見分ける。**",
                        "RFC 9700 §4.15.1 / #544");

                    r.Target("POST /token（grant_type=client_credentials）→ GET /userinfo");

                    r.Step("利用者名を A の Users.Id にした利用者 B で、管理画面からクライアントを登録する");
                    (string ClientId, string ClientSecret) registered =
                        await ManageClientRegistration.RegisterWithSecretAsync(attacker);
                    Assert.False(string.IsNullOrEmpty(registered.ClientId), "前提: クライアントを登録できること");

                    try
                    {
                        r.Step("そのクライアントで、client_credentials のトークンを取る（scope=openid profile email）");
                        JsonResponse token = await attacker.TokenWithBasicAuthAsync(
                            new Dictionary<string, string>()
                            {
                                { "grant_type", "client_credentials" },
                                { "scope", "openid profile email" }
                            },
                            registered.ClientId, registered.ClientSecret);

                        string accessToken = token.String("access_token");
                        Assert.False(string.IsNullOrEmpty(accessToken),
                            "前提: client_credentials のトークンを取れること（HTTP " + (int)token.StatusCode + "）");

                        r.Step("そのトークンで /userinfo を呼ぶ");
                        JsonResponse userinfo = await attacker.UserInfoAsync(accessToken);

                        r.Observe("/userinfo の応答の状態", ((int)userinfo.StatusCode).ToString());

                        string email = userinfo.IsJson ? userinfo.String("email") : null;
                        r.Verify("A のメアドが返らない（以前は返った）",
                            !string.Equals(email, victim.Email, StringComparison.OrdinalIgnoreCase),
                            "A のメアドでない", email ?? "(email が無い)");

                        string name = userinfo.IsJson ? userinfo.String("name") : null;
                        r.Verify("A の利用者名（profile の name）が返らない",
                            !string.Equals(name, victim.UserName, StringComparison.Ordinal),
                            "A の利用者名でない", name ?? "(name が無い)");

                        r.Done();
                    }
                    finally
                    {
                        await ManageClientRegistration.RemoveOneAsync(attacker, registered.ClientId);
                    }
                }
            }
            finally
            {
                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, victimId);
                }
            }
        }

        /// <summary>RT-544.2 利用者名をほかの利用者の Users.Id にした利用者のクライアントの client_credentials のトークンで、動的登録しても、その利用者の登録として増えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54402_クライアントのトークンの動的登録はほかの利用者の登録にならない(string targetKey)
        {
            //  **A も Admin で作る**（クライアント登録の一覧の画面は Admin のロールが要る。User では一覧を見られず、A の側の検証が常に通る）。
            string victimName = "e2e_victim_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            using (IdPClient admin = this.Client(targetKey))
            {
                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);
                HttpResponseMessage createdVictim = await UsersAdmin.CreateAsync(admin, victimName, victimName + "@example.com", "Admin");
                Assert.True(createdVictim.StatusCode == HttpStatusCode.Found || createdVictim.StatusCode == HttpStatusCode.Redirect,
                    "前提: なりすまされる利用者を作れること（HTTP " + (int)createdVictim.StatusCode + "）");
            }

            string victimId = await ClientTokenSubjectTests.CreateImpersonatorAsync(this, targetKey, victimName);

            string apiClientId = null;
            string newClientId = null;

            try
            {
                using (IdPClient attacker = await this.SignedInClientAsync(targetKey, victimId))
                {
                    TestReport r = this.Report("RT-544.2",
                        "利用者名をほかの利用者の Users.Id にした利用者のクライアントで、client_credentials のトークンを取って動的登録しても、その利用者の登録として増えない",
                        "**動的登録の管理の口は、トークンの sub から所有者を引いた**ので、クライアントの識別の名前（所有者の利用者名）を"
                        + "ほかの利用者の `Users.Id` にすると、**その利用者の登録として増えた。**"
                        + "**利用者の関わらないトークンでは、クライアントの所有者（OwnerUserId）から引く。**",
                        "RFC 9700 §4.15.1 / #544");

                    r.Target("POST /token（client_credentials・scope=client_registration）→ POST registration_endpoint");

                    r.Step("利用者 B（利用者名は A の Users.Id）で、専用 scope を持つクライアントを登録する");
                    (string ClientId, string ClientSecret) registered =
                        await ManageClientRegistration.RegisterWithSecretAsync(attacker,
                            new Dictionary<string, string>() { { "Scopes", DynamicClientRegistration.Scope } });
                    apiClientId = registered.ClientId;
                    Assert.False(string.IsNullOrEmpty(apiClientId), "前提: クライアントを登録できること");

                    r.Step("そのクライアントで、client_credentials のトークンを取り、動的登録する");
                    JsonResponse token = await DynamicClientRegistration.ClientCredentialsTokenAsync(
                        attacker, registered.ClientId, registered.ClientSecret);
                    string accessToken = token.String("access_token");
                    Assert.False(string.IsNullOrEmpty(accessToken),
                        "前提: client_credentials のトークンを取れること（HTTP " + (int)token.StatusCode + "）");

                    JsonResponse res = await DynamicClientRegistration.RegisterAsync(
                        attacker, await DynamicClientRegistration.EndpointAsync(attacker), accessToken,
                        DynamicClientRegistration.Metadata("https://rp.example.com/cb544"));
                    newClientId = res.String("client_id");
                    Assert.False(string.IsNullOrEmpty(newClientId),
                        "前提: 動的登録できること（HTTP " + (int)res.StatusCode + "）");

                    r.Step("登録の一覧を、B と A のそれぞれで見る");
                    bool inAttacker = (await ManageClientRegistration.ListAsync(attacker)).Contains(newClientId);

                    bool inVictim;
                    using (IdPClient owner = await this.SignedInClientAsync(targetKey, victimName))
                    {
                        inVictim = (await ManageClientRegistration.ListAsync(owner)).Contains(newClientId);

                        if (inVictim)
                        {
                            await ManageClientRegistration.RemoveOneAsync(owner, newClientId);
                        }
                    }

                    r.Verify("A の登録として増えない（以前は A の登録になった）", !inVictim,
                        "A の一覧に無い", inVictim ? "**A の一覧に在る**" : "A の一覧に無い");
                    r.Verify("クライアントの所有者（B）の登録になる", inAttacker,
                        "B の一覧に在る", inAttacker ? "B の一覧に在る" : "**B の一覧に無い**");

                    r.Done();
                }
            }
            finally
            {
                using (IdPClient attacker = await this.SignedInClientAsync(targetKey, victimId))
                {
                    if (!string.IsNullOrEmpty(newClientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(attacker, newClientId);
                    }

                    if (!string.IsNullOrEmpty(apiClientId))
                    {
                        await ManageClientRegistration.RemoveOneAsync(attacker, apiClientId);
                    }
                }

                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, victimId);
                    await UsersAdmin.DeleteByUserNameAsync(admin, victimName);
                }
            }
        }

        /// <summary>RT-544.3 利用者名をほかの利用者の Users.Id にした利用者のクライアントの JWT Bearer のトークンで、その利用者の値を受け取れない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **JWT Bearer（RFC 7523 §2.1）のトークンも、client_credentials と同じく利用者の関わらないトークン**である（MPAS は assertion の `sub` に `client_id` だけを受ける。#553）。
        /// **トークンの `sub` は、client_credentials と同じくクライアントの識別の名前**（管理画面で登録したクライアントでは、所有者の利用者名）になる。
        /// **今は同じ作り方（`CmnAccessToken.CreateFromClaims` に利用者名を渡さない）を通るので印が付く**が、RT-544.1 は client_credentials しか測っていなかった（#586）。
        /// **JWT Bearer の作り方を変えて印が付かなくなったら、ここで落ちる。**
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54403_JWTBearerのトークンでほかの利用者の値を受け取れない(string targetKey)
        {
            //  **なりすまされる利用者**（A）。
            await using ThrowawayUser victim = await ThrowawayUser.CreateAsync(this, targetKey, "e2e_victim_");

            string victimId = await ClientTokenSubjectTests.CreateImpersonatorAsync(this, targetKey, victim.UserName);

            try
            {
                using (IdPClient attacker = await this.SignedInClientAsync(targetKey, victimId))
                {
                    TestReport r = this.Report("RT-544.3",
                        "利用者名をほかの利用者の Users.Id にした利用者のクライアントで、JWT Bearer のトークンを取って /userinfo を呼んでも、その利用者の値は返らない",
                        "**JWT Bearer のトークンも、client_credentials と同じく利用者の関わらないトークン**で、sub はクライアントの識別の名前（所有者の利用者名）になる。"
                        + "**トークンに印（urn:mpas:client_token）が付き、資源の側はほかの利用者の値を返さない。**",
                        "RFC 9700 §4.15.1 / RFC 7523 §2.1 / #544 / #586");

                    r.Target("POST /token（grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer）→ GET /userinfo");

                    r.Step("利用者名を A の Users.Id にした利用者 B で、管理画面から、公開鍵（RSA）を登録したクライアントを登録する");
                    (string ClientId, string ClientSecret) registered =
                        await ManageClientRegistration.RegisterWithSecretAsync(attacker,
                            new Dictionary<string, string>()
                            {
                                { "JwkRsaPublickey", Base64Url.Encode(Encoding.UTF8.GetBytes(JwsSigner.PublicRsaJwk(attacker))) }
                            });
                    Assert.False(string.IsNullOrEmpty(registered.ClientId), "前提: クライアントを登録できること");

                    try
                    {
                        r.Step("そのクライアントの鍵で署名した assertion（iss・sub は client_id、scope=openid profile email）で、トークンを取る");
                        JsonResponse token = await attacker.TokenAsync(
                            new Dictionary<string, string>()
                            {
                                { "grant_type", JwtBearerAssertion.GrantType },
                                {
                                    "assertion", JwtBearerAssertion.Create(attacker, registered.ClientId,
                                        new Dictionary<string, object>() { { "scope", "openid profile email" } })
                                }
                            });

                        string accessToken = token.String("access_token");
                        Assert.False(string.IsNullOrEmpty(accessToken),
                            "前提: JWT Bearer のトークンを取れること（HTTP " + (int)token.StatusCode + "）");

                        JsonElement payload = Jwt.Payload(accessToken);
                        r.Observe("トークンの sub", Jwt.String(payload, "sub") ?? "(sub が無い)");

                        //  **sub が A の Users.Id になっていなければ、取り違えの形を作れていない**（測る前提）。
                        Assert.True(string.Equals(Jwt.String(payload, "sub"), victimId, StringComparison.Ordinal),
                            "前提: トークンの sub が A の Users.Id（B の利用者名）であること");

                        bool marked = Jwt.KindOf(payload, "urn:mpas:client_token") == JsonValueKind.True;
                        r.Verify("トークンに、利用者の関わらないトークンの印（urn:mpas:client_token: true）が在る",
                            marked, "true", marked ? "true" : Jwt.KindOf(payload, "urn:mpas:client_token").ToString());

                        r.Step("そのトークンで /userinfo を呼ぶ");
                        JsonResponse userinfo = await attacker.UserInfoAsync(accessToken);

                        r.Observe("/userinfo の応答の状態", ((int)userinfo.StatusCode).ToString());

                        string email = userinfo.IsJson ? userinfo.String("email") : null;
                        r.Verify("A のメアドが返らない",
                            !string.Equals(email, victim.Email, StringComparison.OrdinalIgnoreCase),
                            "A のメアドでない", email ?? "(email が無い)");

                        string name = userinfo.IsJson ? userinfo.String("name") : null;
                        r.Verify("A の利用者名（profile の name）が返らない",
                            !string.Equals(name, victim.UserName, StringComparison.Ordinal),
                            "A の利用者名でない", name ?? "(name が無い)");

                        r.Done();
                    }
                    finally
                    {
                        await ManageClientRegistration.RemoveOneAsync(attacker, registered.ClientId);
                    }
                }
            }
            finally
            {
                using (IdPClient admin = this.Client(targetKey))
                {
                    await admin.SignInAsAdministratorAsync();
                    await UsersAdmin.DeleteByUserNameAsync(admin, victimId);
                }
            }
        }

        /// <summary>利用者名を、なりすまされる利用者の Users.Id にした利用者（Admin）を作る</summary>
        /// <param name="test">テスト</param>
        /// <param name="targetKey">対象</param>
        /// <param name="victimName">なりすまされる利用者の利用者名</param>
        /// <returns>なりすまされる利用者の Users.Id（作った利用者の利用者名）</returns>
        /// <remarks>**クライアント登録の画面を開くため、ロールは Admin にする。** 消すのは呼び出し側（`UsersAdmin.DeleteByUserNameAsync`）。</remarks>
        private static async Task<string> CreateImpersonatorAsync(TargetTestBase test, string targetKey, string victimName)
        {
            using (IdPClient admin = test.ClientFor(targetKey))
            {
                await admin.SignInAsAdministratorAsync();
                HttpResponseMessage index = await UsersAdmin.IndexAsync(admin);
                string victimId = UsersAdmin.FindId(await index.Content.ReadAsStringAsync(), victimName);
                Assert.False(string.IsNullOrEmpty(victimId), "前提: なりすまされる利用者の Users.Id を一覧から読めること");

                HttpResponseMessage created = await UsersAdmin.CreateAsync(
                    admin, victimId, "e2e_attacker_" + Guid.NewGuid().ToString("N").Substring(0, 8) + "@example.com", "Admin");
                Assert.True(created.StatusCode == HttpStatusCode.Found || created.StatusCode == HttpStatusCode.Redirect,
                    "前提: 利用者名を A の Users.Id にした利用者を作れること（HTTP " + (int)created.StatusCode + "）");

                return victimId;
            }
        }
    }
}
