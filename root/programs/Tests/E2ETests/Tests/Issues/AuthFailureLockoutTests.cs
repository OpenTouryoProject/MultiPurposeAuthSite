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
//* クラス名        ：AuthFailureLockoutTests
//* クラス日本語名  ：RT-305 認証の失敗を数えて断る（段階 2・段階 4）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/16  玄人 幸道         新規（#305 の段階 2）
//*  2026/11/02  玄人 幸道         同時に間違えても、すべて数える（RT-316.1・RT-316.2）
//*  2026/11/03  玄人 幸道         同時の失敗の数えと、同時の同意の記録（RT-331.1・RT-331.2）
//*  2026/11/04  玄人 幸道         ロックアウトの窓を過ぎてから確かめたときは、数え直す（#331）
//*  2026/11/04  玄人 幸道         クライアント名を改めた（TestClient1〜4・6。TestClient5 は種データの TestClient_36 へ移した）
//*  2026/11/29  玄人 幸道         RT-305.8 の断っている間の応答を invalid_grant で確かめ、誤パスワードと同じ error_description かも見る（#443）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Extended;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-305（段階 2）. **認証の失敗を数えて、一定回数で一定時間断る**（#305）。
    /// </summary>
    /// <remarks>
    /// | 鍵 | 何の失敗か | 測るケース |
    /// |---|---|---|
    /// | `device_verify:<利用者>` | **`user_code` の投入**（RFC 8628 §5.2） | **`RT-305.3`** |
    /// | `client:<client_id>` ＋ `ip:<送信元>` | **クライアント認証** | **`RT-305.4`** / **`RT-305.7`**（段階 4） |
    /// | `Users` 表の `AccessFailedCount` | **`/token` の `grant_type=password`** | **`RT-305.8`**（段階 4） |
    ///
    /// **断っていることは、応答では区別できない**（`invalid_client` /
    /// `invalid_grant` のまま。教えない。#443 より前の `/token` の `grant_type=password` は `access_denied`）。
    /// **見える形は「正しい資格情報でも通らない」**こと — **それをこの 4 件で測る。**
    ///
    /// **使い捨ての利用者とクライアントで測る。**
    /// **共用のテスト利用者やクライアントを断ると、並行して走る他のテストが落ちる。**
    ///
    /// **既定の通しは、`test.ps1` が `AuthFailureMaxAttempts=20` /
    /// `AuthFailureLockoutSeconds=5` を渡して回る**
    /// （**上限を低くすると、負の経路のケースが共用のクライアントを断ってしまう**。`14_TESTING.md`）。
    /// **数えない配備（0）では Skip する。**
    ///
    /// **段階 4 の 2 件。**
    ///
    /// | | |
    /// |---|---|
    /// | **`RT-305.7`** | **断りが送信元ごとに分かれている**こと。**`X-Forwarded-For` で送信元を変えて測る**ので、**`UseForwardedHeaders` を有効にした net10.0 版でだけ測れる**（他は Skip）。**単独で回す**（`14_TESTING.md`） |
    /// | **`RT-305.8`** | **`/token` の `grant_type=password` が、画面のサインインと同じロックアウトに乗っている**こと。**ROPC が無効な配備では Skip** |
    /// </remarks>
    public class AuthFailureLockoutTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public AuthFailureLockoutTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-305.3

        /// <summary>RT-305.3 user_code を続けて間違えると、その利用者は断られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30503_user_codeを続けて間違えると断られる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                int max = AuthFailureLockoutTests.SettingOf(admin, "AuthFailureMaxAttempts", 0);
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "AuthFailureLockoutSeconds", 300);

                Skip.If(max <= 0, "AuthFailureMaxAttempts が 0（数えない配備）です。");
                Skip.If(30 < lockoutSeconds,
                    "AuthFailureLockoutSeconds が " + lockoutSeconds + " 秒で、待つには長すぎます。");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3053_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = name + "@example.com";
                string password = admin.Config.Get("TestUserPWD");

                TestReport r = this.Report("RT-305.3",
                    "`user_code` を続けて間違えると、その利用者は一定時間断られる",
                    "**機器の `user_code` は、画面から人が打ち込む。**"
                    + "**間違えた回数を数えていなかった**ので、**当て続けられた**"
                    + "（`ANALYSIS-IdP.md` の D-13。RFC 8628 §5.2 は制限を要求する）。"
                    + "**断っている間は、正しい `user_code` でも通さない** — "
                    + "**それが「効いている」ことの見え方**である。",
                    "RFC 8628 §5.2 / #305 の段階 2");

                r.Target("POST /device_verify（使い捨ての利用者。上限 " + max
                    + " 回 / " + lockoutSeconds + " 秒）");

                try
                {
                    r.Step("(1) 使い捨ての利用者を作る（共用のテスト利用者を断らないため）");

                    Assert.True(AuthFailureLockoutTests.IsRedirect(
                        await UsersAdmin.CreateAsync(admin, name, email, "User")),
                        "前提: 利用者を作れること");

                    r.Step("(2) 機器 : POST /device_authz で user_code を得る");

                    ClientRegistration reg = Flows.Registration(admin, KnownClients.DeviceClient);
                    JsonResponse start = await DeviceAuthorizationTests.StartAsync(admin, reg.ClientId);
                    string userCode = start.String("user_code");

                    Assert.False(string.IsNullOrEmpty(userCode), "前提: user_code が発行されること");

                    using (IdPClient user = this.Client(targetKey))
                    {
                        Assert.True(await user.TrySignInAsync(name, password),
                            "前提: 使い捨ての利用者でサインインできること");

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        //    **通ってしまうと user_code は使われる**ので、数え直すときは新しく取る。
                        bool duringLockout = false;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            if (1 < attempt)
                            {
                                start = await DeviceAuthorizationTests.StartAsync(admin, reg.ClientId);
                                userCode = start.String("user_code");
                            }

                            if (attempt == 1)
                            {
                                r.Step("(3) 間違った user_code を " + max + " 回送る");
                            }

                            for (int i = 0; i < max; i++)
                            {
                                //  **最後の 1 回（上限に届かせる要求）を送る直前から測る。**
                                if (i == max - 1)
                                {
                                    watch = Stopwatch.StartNew();
                                }

                                bool wrong = await user.SubmitDeviceUserCodeAsync(
                                    "wrong" + i.ToString(), true);

                                r.Verify("間違いは受け付けない（" + (i + 1) + " 回目）", !wrong,
                                    "受け付けない", wrong ? "**受け付けた**" : "受け付けなかった");
                            }

                            if (attempt == 1)
                            {
                                r.Step("(4) 正しい user_code を送っても、断られる");
                            }

                            duringLockout = await user.SubmitDeviceUserCodeAsync(userCode, true);

                            watch.Stop();
                        }
                        while (LockoutWindow.Retry(!duringLockout, watch.Elapsed, lockoutSeconds, attempt));

                        r.Verify("正しい user_code でも通らない", !duringLockout,
                            "通らない", LockoutWindow.Describe(!duringLockout, "通らなかった", "通ってしまった",
                                watch.Elapsed, lockoutSeconds, attempt));

                        r.Step("(5) " + lockoutSeconds + " ＋ 1 秒待つと、また通る");

                        await Task.Delay(TimeSpan.FromSeconds(lockoutSeconds + 1));

                        bool afterLockout = await user.SubmitDeviceUserCodeAsync(userCode, true);

                        r.Verify("待てば通る", afterLockout,
                            "通る", afterLockout ? "通った" : "**通らない（断りが解けていない）**");

                        r.Note("**断りは「その利用者」に効く**（`device_verify:<利用者>`）。"
                            + "**間違えた `user_code` では、どの要求を狙ったか分からない**ので、"
                            + "**投入した人で数えている。**");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-305.4

        /// <summary>RT-305.4 クライアント認証を続けて失敗すると断られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30504_クライアント認証を続けて失敗すると断られる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                int max = AuthFailureLockoutTests.SettingOf(admin, "AuthFailureMaxAttempts", 0);
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "AuthFailureLockoutSeconds", 300);

                Skip.If(max <= 0, "AuthFailureMaxAttempts が 0（数えない配備）です。");
                Skip.If(30 < lockoutSeconds,
                    "AuthFailureLockoutSeconds が " + lockoutSeconds + " 秒で、待つには長すぎます。");

                TestReport r = this.Report("RT-305.4",
                    "クライアント認証を続けて失敗すると、その `client_id` は一定時間断られる",
                    "**`client_secret` は何回でも試せた**（`ANALYSIS-IdP.md` の D-13）。"
                    + "**連続した失敗を数え、上限で断る。**"
                    + "**断っている間は、正しい `client_secret` でも通さない。**"
                    + "**応答は従来どおり `invalid_client`** で、"
                    + "**断っていること自体は教えない。**",
                    "#305 の段階 2 / RFC 6749 §5.2（invalid_client）");

                r.Target("POST /revoke（使い捨ての利用者のクライアント登録。上限 " + max
                    + " 回 / " + lockoutSeconds + " 秒）");

                r.Step("(1) 使い捨ての利用者を作り、その利用者でクライアントを登録する");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3054_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = name + "@example.com";
                string password = admin.Config.Get("TestUserPWD");

                //  **ロールは Admin**（#299 と同じ事情）。
                //    **クライアント登録の画面（`/Manage/AddSaml2OAuth2Data`）は
                //    `SystemAdmin` か `Admin` でなければ開かない。**
                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, email, "Admin")),
                    "前提: 利用者を作れること");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        Assert.True(await client.TrySignInAsync(name, password),
                            "前提: 使い捨ての利用者でサインインできること");

                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(client);

                        string clientId = registered.ClientId;
                        string secret = registered.ClientSecret;

                        Assert.False(string.IsNullOrEmpty(clientId), "前提: クライアントを登録できること");
                        Assert.False(string.IsNullOrEmpty(secret), "前提: client_secret が発行されること");

                        r.Step("(2) 正しい秘密なら通る（断る前の確認）");

                        JsonResponse before = await AuthFailureLockoutTests.RevokeAsync(
                            client, clientId, secret);

                        r.VerifyEqual("HTTP 200", "200", ((int)before.StatusCode).ToString());

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        JsonResponse duringLockout = null;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            if (attempt == 1)
                            {
                                r.Step("(3) 間違った秘密で " + max + " 回失敗する");
                            }

                            for (int i = 0; i < max; i++)
                            {
                                //  **最後の 1 回（上限に届かせる要求）を送る直前から測る。**
                                if (i == max - 1)
                                {
                                    watch = Stopwatch.StartNew();
                                }

                                JsonResponse wrong = await AuthFailureLockoutTests.RevokeAsync(
                                    client, clientId, "wrong-secret-" + i.ToString());

                                r.VerifyEqual("invalid_client（" + (i + 1) + " 回目）",
                                    "invalid_client", wrong.Error);
                            }

                            if (attempt == 1)
                            {
                                r.Step("(4) 正しい秘密でも断られる");
                            }

                            duringLockout = await AuthFailureLockoutTests.RevokeAsync(
                                client, clientId, secret);

                            watch.Stop();
                        }
                        while (LockoutWindow.Retry(duringLockout.Error == "invalid_client",
                            watch.Elapsed, lockoutSeconds, attempt));

                        //  **断られなかったときだけ、窓に対していつ確かめたかを添える**（合否は error の一致で決まる）。
                        r.VerifyEqual("正しい秘密でも invalid_client", "invalid_client",
                            (duringLockout.Error == "invalid_client") ? duringLockout.Error
                                : LockoutWindow.Describe(false, "",
                                    "HTTP " + (int)duringLockout.StatusCode + "（error=" + (duringLockout.Error ?? "なし") + "）",
                                    watch.Elapsed, lockoutSeconds, attempt));

                        r.Step("(5) " + lockoutSeconds + " ＋ 1 秒待つと、また通る");

                        await Task.Delay(TimeSpan.FromSeconds(lockoutSeconds + 1));

                        JsonResponse afterLockout = await AuthFailureLockoutTests.RevokeAsync(
                            client, clientId, secret);

                        r.VerifyEqual("待てば HTTP 200", "200", ((int)afterLockout.StatusCode).ToString());

                        r.Note("**断りは「`client_id` ＋ 送信元」ごと**である（段階 4）。"
                            + "**他のクライアントも、他の送信元も、影響を受けない**"
                            + "（**このケースは 1 つの送信元から測っている**ので、"
                            + "**送信元ごとに分かれていること自体は `RT-305.7`**）。 "
                            + "**使い捨ての利用者で登録している** — "
                            + "**当時はクライアント登録が 1 人 1 件**で、"
                            + "**共用の利用者で登録すると、`RT-277.1` と登録を奪い合った**"
                            + "（実測で踏んだ。`14_TESTING.md`）。 "
                            + "**#307 の段階 5-a-1 で 1 人 n 件になったが、使い捨てのままにしている** — "
                            + "**管理画面が扱うのは、その利用者の 1 件**だからである。");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-305.7

        /// <summary>RT-305.7 クライアント認証の断りは、送信元ごとに分かれる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **段階 2 は `client_id` だけで数えていた。**
        /// **`client_id` は authorize の URL に載る、外から見える値**なので、
        /// **誰でも、間違った秘密を上限まで送るだけで、そのクライアントを止められた** —
        /// **同じ `client_id` の利用者が多数いる配備では、被害がその人数分になる。**
        ///
        /// **段階 4 で、送信元を鍵に混ぜた。**
        /// **断るのは失敗を重ねた送信元だけで、他の送信元は通ったまま** —
        /// **それをここで測る。**
        ///
        /// **1 台のホストから測るので、送信元は `X-Forwarded-For` で変える。**
        /// **だから `UseForwardedHeaders` を有効にした net10.0 版でだけ測れる**
        /// （**net48 版は転送ヘッダを戻さない**）。
        /// **通しでは Skip**（通しは転送ヘッダを取り込まない）。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30507_断りは送信元ごとに分かれる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                int max = AuthFailureLockoutTests.SettingOf(admin, "AuthFailureMaxAttempts", 0);
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "AuthFailureLockoutSeconds", 300);

                Skip.If(max <= 0, "AuthFailureMaxAttempts が 0（数えない配備）です。");

                //  **net48 版は転送ヘッダを戻さない**（`Request.UserHostAddress` そのまま）。
                Skip.If(targetKey != TestEnv.CoreKey,
                    "net48 版は X-Forwarded-For を取り込まないので、送信元を変えて測れません。");

                //  **取り込みが有効でなければ、送信元は 127.0.0.1 のままで、鍵が分かれない。**
                Skip.If(!AuthFailureLockoutTests.IsOn(admin, "UseForwardedHeaders"),
                    "UseForwardedHeaders が on ではありません"
                    + "（単独で回す手順は 14_TESTING.md）。");

                TestReport r = this.Report("RT-305.7",
                    "クライアント認証の断りは、失敗を重ねた送信元だけに効く",
                    "**段階 2 は `client_id` だけで数えていた。**"
                    + "**`client_id` は外から見える値**なので、"
                    + "**誰でも、間違った秘密を上限まで送るだけで、そのクライアントを止められた**"
                    + "（**同じ `client_id` の利用者が多数いる配備では、"
                    + "ロックアウトがそのまま妨害の手段になる**）。"
                    + "**段階 4 で送信元を鍵に混ぜた** — "
                    + "**断るのはその送信元だけで、他の送信元は通ったままである。**",
                    "#305 の段階 4");

                string ipA = "198.51.100.1";
                string ipB = "198.51.100.2";

                r.Target("POST /revoke（X-Forwarded-For で送信元を変える。上限 " + max
                    + " 回 / " + lockoutSeconds + " 秒）");

                r.Step("(1) 使い捨ての利用者を作り、その利用者でクライアントを登録する");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3057_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = name + "@example.com";
                string password = admin.Config.Get("TestUserPWD");

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, email, "Admin")),
                    "前提: 利用者を作れること");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        Assert.True(await client.TrySignInAsync(name, password),
                            "前提: 使い捨ての利用者でサインインできること");

                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(client);

                        string clientId = registered.ClientId;
                        string secret = registered.ClientSecret;

                        Assert.False(string.IsNullOrEmpty(clientId), "前提: クライアントを登録できること");
                        Assert.False(string.IsNullOrEmpty(secret), "前提: client_secret が発行されること");

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        JsonResponse fromA = null;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            if (attempt == 1)
                            {
                                r.Step("(2) 送信元 " + ipA + " から、間違った秘密で " + max + " 回失敗する");
                            }

                            for (int i = 0; i < max; i++)
                            {
                                //  **最後の 1 回（上限に届かせる要求）を送る直前から測る。**
                                if (i == max - 1)
                                {
                                    watch = Stopwatch.StartNew();
                                }

                                JsonResponse wrong = await AuthFailureLockoutTests.RevokeFromAsync(
                                    client, clientId, "wrong-secret-" + i.ToString(), ipA);

                                r.VerifyEqual("invalid_client（" + (i + 1) + " 回目）",
                                    "invalid_client", wrong.Error);
                            }

                            if (attempt == 1)
                            {
                                r.Step("(3) 送信元 " + ipA + " は、正しい秘密でも断られる");
                            }

                            fromA = await AuthFailureLockoutTests.RevokeFromAsync(
                                client, clientId, secret, ipA);

                            watch.Stop();
                        }
                        while (LockoutWindow.Retry(fromA.Error == "invalid_client",
                            watch.Elapsed, lockoutSeconds, attempt));

                        //  **断られなかったときだけ、窓に対していつ確かめたかを添える**（合否は error の一致で決まる）。
                        r.VerifyEqual("正しい秘密でも invalid_client", "invalid_client",
                            (fromA.Error == "invalid_client") ? fromA.Error
                                : LockoutWindow.Describe(false, "",
                                    "HTTP " + (int)fromA.StatusCode + "（error=" + (fromA.Error ?? "なし") + "）",
                                    watch.Elapsed, lockoutSeconds, attempt));

                        r.Step("(4) 送信元 " + ipB + " は、同じ `client_id` でも通る（段階 4 の要点）");

                        JsonResponse fromB = await AuthFailureLockoutTests.RevokeFromAsync(
                            client, clientId, secret, ipB);

                        r.VerifyEqual("別の送信元は HTTP 200", "200",
                            ((int)fromB.StatusCode).ToString());

                        r.Step("(5) " + lockoutSeconds + " ＋ 1 秒待つと、" + ipA + " も通る");

                        await Task.Delay(TimeSpan.FromSeconds(lockoutSeconds + 1));

                        JsonResponse afterLockout = await AuthFailureLockoutTests.RevokeFromAsync(
                            client, clientId, secret, ipA);

                        r.VerifyEqual("待てば HTTP 200", "200",
                            ((int)afterLockout.StatusCode).ToString());

                        r.Note("**段階 2 では (4) も断られた**（鍵が `client_id` だけだったため）。"
                            + "**多数の送信元から分散して試す経路は、ここでは止まらない** — "
                            + "**口ごとのレート制限が、その頭を打つ**（段階 3 の `RT-305.6`）。 "
                            + "**`UseForwardedHeaders` を使うなら "
                            + "`ForwardedHeadersKnownProxies` を必ず指定すること** — "
                            + "**指定しないと、クライアントが送信元を詐称して鍵を変えられる。**");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-305.8

        /// <summary>RT-305.8 /token のパスワードも、続けて間違えると断られる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **`grant_type=password` だけ、パスワードの失敗を数えていなかった**
        /// （`VerifyHashedPassword` を直に呼んでいて、`SignInManager` を通らないため）。
        /// **画面のサインインのロックアウトが効かず、何回でも試せた。**
        ///
        /// **段階 4 で、画面と同じ数えに合流させた**
        /// （`MaxFailedAccessAttemptsBeforeLockout` /
        /// `DefaultAccountLockoutTimeSpanFromSeconds`）。
        ///
        /// **クライアント認証は、どの回も正しい秘密で通す** —
        /// **測るのは利用者のパスワードの数え**であって、`client:` の数えではない。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT30508_tokenのパスワードも続けて間違えると断られる(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                //  **ROPC は雛形の既定で無効**（#220）。有効な環境でだけ測る。
                await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "password");

                int max = AuthFailureLockoutTests.SettingOf(
                    admin, "MaxFailedAccessAttemptsBeforeLockout", 0);
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "DefaultAccountLockoutTimeSpanFromSeconds", 300);

                Skip.If(max <= 0,
                    "MaxFailedAccessAttemptsBeforeLockout が 0（数えない配備）です。");
                Skip.If(30 < lockoutSeconds,
                    "DefaultAccountLockoutTimeSpanFromSeconds が " + lockoutSeconds
                    + " 秒で、待つには長すぎます。");

                TestReport r = this.Report("RT-305.8",
                    "`/token` の `grant_type=password` も、続けて間違えると断られる",
                    "**この口だけ、パスワードの失敗を数えていなかった** — "
                    + "**`SignInManager` を通らず、`VerifyHashedPassword` を直に呼んでいた**ため、"
                    + "**画面のサインインのロックアウトが効かなかった。**"
                    + "**クライアント認証の失敗は数えていたが、それはクライアントの秘密の話**であって、"
                    + "**同じ `client_id` の下で利用者名を変えながら試す経路は止まらなかった。**"
                    + "**応答は、どの場合も誤パスワードと同じ `invalid_grant`**"
                    + "（**断っていることも、利用者が居るかも、教えない**。`TC-4.2`。#443 より前は `access_denied`）。",
                    "RFC 6749 §4.3 / §5.2（invalid_grant）/ #305 の段階 4 / #443");

                r.Target("POST /token（grant_type=password。使い捨ての利用者。上限 " + max
                    + " 回 / " + lockoutSeconds + " 秒）");

                r.Step("(1) 使い捨ての利用者を作る（共用のテスト利用者を断らないため）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3058_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string email = name + "@example.com";
                string password = admin.Config.Get("TestUserPWD");

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, email, "User")),
                    "前提: 利用者を作れること");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        //  **クライアント認証は、どの回も正しい秘密で通す。**
                        ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                        r.Step("(2) 正しいパスワードなら通る（断る前の確認）");

                        JsonResponse before = await AuthFailureLockoutTests.PasswordGrantAsync(
                            client, reg, name, password);

                        r.Verify("access_token が出る",
                            !string.IsNullOrEmpty(before.AccessToken),
                            "出る", string.IsNullOrEmpty(before.AccessToken)
                                ? "**出ない（error=" + (before.Error ?? "なし") + "）**" : "出た");

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        JsonResponse duringLockout = null;
                        JsonResponse lastWrong = null;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            if (attempt == 1)
                            {
                                r.Step("(3) 間違ったパスワードで " + max + " 回失敗する");
                            }

                            for (int i = 0; i < max; i++)
                            {
                                //  **最後の 1 回（上限に届かせる要求）を送る直前から測る。**
                                if (i == max - 1)
                                {
                                    watch = Stopwatch.StartNew();
                                }

                                JsonResponse wrong = await AuthFailureLockoutTests.PasswordGrantAsync(
                                    client, reg, name, "WRONG-PASSWORD-" + i.ToString());
                                lastWrong = wrong;

                                r.Verify("トークンを出さない（" + (i + 1) + " 回目）",
                                    string.IsNullOrEmpty(wrong.AccessToken),
                                    "出さない", string.IsNullOrEmpty(wrong.AccessToken)
                                        ? "出さなかった" : "**出してしまった**");
                            }

                            if (attempt == 1)
                            {
                                r.Step("(4) 正しいパスワードでも断られる");
                            }

                            duringLockout = await AuthFailureLockoutTests.PasswordGrantAsync(
                                client, reg, name, password);

                            watch.Stop();
                        }
                        while (LockoutWindow.Retry(string.IsNullOrEmpty(duringLockout.AccessToken),
                            watch.Elapsed, lockoutSeconds, attempt));

                        r.Verify("正しいパスワードでもトークンが出ない",
                            string.IsNullOrEmpty(duringLockout.AccessToken),
                            "出ない", LockoutWindow.Describe(string.IsNullOrEmpty(duringLockout.AccessToken),
                                "出なかった", "出てしまった（断りが効いていない）",
                                watch.Elapsed, lockoutSeconds, attempt));

                        r.VerifyEqual("応答は誤パスワードと同じ invalid_grant",
                            "invalid_grant", duringLockout.Error);

                        r.VerifyEqual("error_description も誤パスワードと同じ",
                            lastWrong.ErrorDescription ?? "（無い）", duringLockout.ErrorDescription ?? "（無い）");

                        r.Step("(5) " + lockoutSeconds + " ＋ 1 秒待つと、また通る");

                        await Task.Delay(TimeSpan.FromSeconds(lockoutSeconds + 1));

                        JsonResponse afterLockout = await AuthFailureLockoutTests.PasswordGrantAsync(
                            client, reg, name, password);

                        r.Verify("待てば access_token が出る",
                            !string.IsNullOrEmpty(afterLockout.AccessToken),
                            "出る", string.IsNullOrEmpty(afterLockout.AccessToken)
                                ? "**出ない（断りが解けていない。error="
                                    + (afterLockout.Error ?? "なし") + "）**" : "出た");

                        r.Note("**数えているのは `Users` 表**（`AccessFailedCount` / "
                            + "`LockoutEndDateUtc`）であって、`AuthFailure` 表ではない。 "
                            + "**画面のサインインと同じ数え**なので、"
                            + "**口を変えれば回数が戻る、という抜けが無い。** "
                            + "**利用者名が見つからないときは数えられない**（鍵が無い）— "
                            + "**利用者名を変えながら試す経路は、"
                            + "口ごとのレート制限が頭を打つ**（段階 3）。");
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-316

        /// <summary>RT-316.1 画面のサインインを同時に間違えても、すべて数える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT31601_画面のサインインを同時に間違えてもすべて数える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                int max = AuthFailureLockoutTests.SettingOf(
                    admin, "MaxFailedAccessAttemptsBeforeLockout", 0);

                Skip.If(max <= 0,
                    "MaxFailedAccessAttemptsBeforeLockout が 0（数えない配備）です。");

                TestReport r = this.Report("RT-316.1",
                    "画面のサインインを同時に間違えても、すべて数える",
                    "**`Users` の更新は後勝ちだったので、並行した失敗が少なく数えられ、ロックアウトに届きにくかった。** "
                    + "**競合したら読み直して数え直す。**",
                    "#316");

                r.Target("POST /Account/Login（使い捨ての利用者。同時に " + max + " 回）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3161_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "DefaultAccountLockoutTimeSpanFromSeconds", 300);

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "User")),
                    "前提: 利用者を作れること");

                List<IdPClient> clients = new List<IdPClient>();

                try
                {
                    //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                    bool signedIn = false;
                    Stopwatch watch = null;
                    int attempt = 0;

                    do
                    {
                        attempt++;

                        //  **同時に送るのは 上限 - 1 回。最後の 1 回を、確かめる直前に送る。**
                        //    **同時に上限まで送ると、応答が揃うまでにロックアウトが解けて、正しいパスワードで入れてしまう**
                        //    （`-Launch` では 5 秒。負荷の高い通しで踏んだ）。
                        //    **1 回でも少なく数えられていれば、最後の 1 回で上限に届かず、入れる。**
                        if (attempt == 1)
                        {
                            r.Step("(1) 間違ったパスワードで、同時に 上限 - 1 回（" + (max - 1) + " 回）失敗する");
                        }

                        List<Task<bool>> attempts = new List<Task<bool>>();

                        for (int i = 0; i < max - 1; i++)
                        {
                            IdPClient client = this.Client(targetKey);
                            clients.Add(client);
                            attempts.Add(client.TrySignInAsync(name, "WRONG-PASSWORD-" + i.ToString()));
                        }

                        bool[] results = await Task.WhenAll(attempts);

                        r.VerifyEqual("どの回も入れない", "0",
                            results.Count(x => x).ToString());

                        if (attempt == 1)
                        {
                            r.Step("(2) もう 1 回間違えて、上限に届かせる");
                        }

                        //  **ここから測る**（上限に届かせる要求を送る直前）。
                        watch = Stopwatch.StartNew();

                        using (IdPClient last = this.Client(targetKey))
                        {
                            bool lastResult = await last.TrySignInAsync(name, "WRONG-PASSWORD-LAST");

                            r.Verify("最後の 1 回も入れない", !lastResult,
                                "入れない", lastResult ? "**入れた**" : "入れなかった");
                        }

                        if (attempt == 1)
                        {
                            r.Step("(3) 正しいパスワードでも断られる");
                        }

                        using (IdPClient client = this.Client(targetKey))
                        {
                            signedIn = await client.TrySignInAsync(name, password);
                        }

                        watch.Stop();
                    }
                    while (LockoutWindow.Retry(!signedIn, watch.Elapsed, lockoutSeconds, attempt));

                    r.Verify("**正しいパスワードでも入れない**", !signedIn,
                        "入れない", LockoutWindow.Describe(!signedIn, "入れなかった", "入れた",
                            watch.Elapsed, lockoutSeconds, attempt));
                }
                finally
                {
                    clients.ForEach(x => x.Dispose());
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        /// <summary>RT-316.2 /token のパスワードを同時に間違えても、すべて数える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT31602_tokenのパスワードを同時に間違えてもすべて数える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                //  **ROPC は雛形の既定で無効**（#220）。有効な環境でだけ測る。
                await Flows.SkipIfGrantTypeNotSupportedAsync(admin, "password");

                int max = AuthFailureLockoutTests.SettingOf(
                    admin, "MaxFailedAccessAttemptsBeforeLockout", 0);

                Skip.If(max <= 0,
                    "MaxFailedAccessAttemptsBeforeLockout が 0（数えない配備）です。");

                TestReport r = this.Report("RT-316.2",
                    "`/token` のパスワードを同時に間違えても、すべて数える",
                    "**読み・足し・書きの 3 手が原子的でなく、並行した失敗が少なく数えられていた**"
                    + "（`ANALYSIS-IdP.md` の E-14）。**競合したら読み直して数え直す。**",
                    "RFC 6749 §4.3 / #316");

                r.Target("POST /token（grant_type=password。使い捨ての利用者。同時に " + max + " 回）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3162_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");
                int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                    admin, "DefaultAccountLockoutTimeSpanFromSeconds", 300);

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "User")),
                    "前提: 利用者を作れること");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        bool blocked = false;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            //  **同時に送るのは 上限 - 1 回**（理由は RT-316.1 と同じ）。
                            if (attempt == 1)
                            {
                                r.Step("(1) 間違ったパスワードで、同時に 上限 - 1 回（" + (max - 1) + " 回）失敗する");
                            }

                            List<Task<JsonResponse>> attempts = new List<Task<JsonResponse>>();

                            for (int i = 0; i < max - 1; i++)
                            {
                                attempts.Add(AuthFailureLockoutTests.PasswordGrantAsync(
                                    client, reg, name, "WRONG-PASSWORD-" + i.ToString()));
                            }

                            JsonResponse[] wrongs = await Task.WhenAll(attempts);

                            r.VerifyEqual("どの回もトークンを出さない", "0",
                                wrongs.Count(x => !string.IsNullOrEmpty(x.AccessToken)).ToString());

                            if (attempt == 1)
                            {
                                r.Step("(2) もう 1 回間違えて、上限に届かせる");
                            }

                            //  **ここから測る**（上限に届かせる要求を送る直前）。
                            watch = Stopwatch.StartNew();

                            JsonResponse last = await AuthFailureLockoutTests.PasswordGrantAsync(
                                client, reg, name, "WRONG-PASSWORD-LAST");

                            r.Verify("最後の 1 回もトークンを出さない",
                                string.IsNullOrEmpty(last.AccessToken),
                                "出さない", string.IsNullOrEmpty(last.AccessToken)
                                    ? "出さなかった" : "**出してしまった**");

                            if (attempt == 1)
                            {
                                r.Step("(3) 正しいパスワードでも断られる");
                            }

                            JsonResponse correct = await AuthFailureLockoutTests.PasswordGrantAsync(
                                client, reg, name, password);

                            watch.Stop();
                            blocked = string.IsNullOrEmpty(correct.AccessToken);
                        }
                        while (LockoutWindow.Retry(blocked, watch.Elapsed, lockoutSeconds, attempt));

                        r.Verify("**正しいパスワードでもトークンが出ない**", blocked,
                            "出ない", LockoutWindow.Describe(blocked, "出なかった", "出てしまった",
                                watch.Elapsed, lockoutSeconds, attempt));
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-331.1

        /// <summary>RT-331.1 クライアント認証を同時に間違えても、すべて数える</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT33101_クライアント認証を同時に間違えてもすべて数える(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                int max = AuthFailureLockoutTests.SettingOf(admin, "AuthFailureMaxAttempts", 0);

                Skip.If(max <= 0, "AuthFailureMaxAttempts が 0（数えない配備）です。");

                TestReport r = this.Report("RT-331.1",
                    "クライアント認証を同時に間違えても、すべて数える",
                    "**`AuthFailureProvider.Record` は、読んで足して書き戻していた**ので、"
                    + "**並行した失敗が少なく数えられ、断りに届きにくかった。**"
                    + "**同時の 1 件目が重なると、主キーの違反にもなり得た。**",
                    "#331 / RFC 6749 §5.2（invalid_client）");

                r.Target("POST /revoke（使い捨てのクライアント。同時に 上限 - 1 回）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3311_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "Admin")),
                    "前提: 利用者を作れること");

                try
                {
                    using (IdPClient client = this.Client(targetKey))
                    {
                        Assert.True(await client.TrySignInAsync(name, password),
                            "前提: 使い捨ての利用者でサインインできること");

                        (string ClientId, string ClientSecret) registered =
                            await ManageClientRegistration.RegisterWithSecretAsync(client);

                        //  **窓を過ぎてから確かめたときは、数え直す**（#331。`LockoutWindow`）。
                        int lockoutSeconds = AuthFailureLockoutTests.SettingOf(
                            admin, "AuthFailureLockoutSeconds", 300);
                        JsonResponse correct = null;
                        Stopwatch watch = null;
                        int attempt = 0;

                        do
                        {
                            attempt++;

                            //  **同時に送るのは 上限 - 1 回。最後の 1 回を、確かめる直前に送る**（RT-316.1 と同じ）。
                            if (attempt == 1)
                            {
                                r.Step("(1) 間違った秘密で、同時に 上限 - 1 回（" + (max - 1) + " 回）失敗する");
                            }

                            List<Task<JsonResponse>> attempts = new List<Task<JsonResponse>>();

                            for (int i = 0; i < max - 1; i++)
                            {
                                attempts.Add(AuthFailureLockoutTests.RevokeAsync(
                                    client, registered.ClientId, "wrong-secret-" + i.ToString()));
                            }

                            JsonResponse[] wrongs = await Task.WhenAll(attempts);

                            r.VerifyEqual("どの回も invalid_client", "0",
                                wrongs.Count(x => x.Error != "invalid_client").ToString());

                            if (attempt == 1)
                            {
                                r.Step("(2) もう 1 回間違えて、上限に届かせる");
                            }

                            //  **ここから測る**（上限に届かせる要求を送る直前）。
                            watch = Stopwatch.StartNew();

                            JsonResponse last = await AuthFailureLockoutTests.RevokeAsync(
                                client, registered.ClientId, "wrong-secret-last");

                            r.VerifyEqual("最後の 1 回も invalid_client", "invalid_client", last.Error);

                            if (attempt == 1)
                            {
                                r.Step("(3) 正しい秘密でも断られる");
                            }

                            correct = await AuthFailureLockoutTests.RevokeAsync(
                                client, registered.ClientId, registered.ClientSecret);

                            watch.Stop();
                        }
                        while (LockoutWindow.Retry(correct.Error == "invalid_client",
                            watch.Elapsed, lockoutSeconds, attempt));

                        //  **断られなかったときだけ、窓に対していつ確かめたかを添える**（合否は error の一致で決まる）。
                        r.VerifyEqual("**正しい秘密でも invalid_client**", "invalid_client",
                            (correct.Error == "invalid_client") ? correct.Error
                                : LockoutWindow.Describe(false, "",
                                    "HTTP " + (int)correct.StatusCode + "（error=" + (correct.Error ?? "なし") + "）",
                                    watch.Elapsed, lockoutSeconds, attempt));
                    }
                }
                finally
                {
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        /// <summary>RT-331.2 同意を同時に記録しても、落ちず、どの scope も消えない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT33102_同意を同時に記録しても落ちずscopeも消えない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-331.2",
                    "同意を同時に記録しても、落ちず、どの scope も消えない",
                    "**`ConsentProvider.Grant` は、読んでから入れるか書き戻していた**ので、"
                    + "**同時の 1 件目が主キーの違反になり、後の書き込みが前の scope を消し得た。**",
                    "#331 / OIDC Core 1.0 §3.1.2.4");

                r.Target("GET /Account/OAuth2Authorize（使い捨ての利用者。scope を変えて同時に 8 回）");

                await admin.SignInAsAdministratorAsync();
                await UsersAdmin.SkipIfLockedDownAsync(admin);

                string name = "e2e_rt3312_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string password = admin.Config.Get("TestUserPWD");

                Assert.True(AuthFailureLockoutTests.IsRedirect(
                    await UsersAdmin.CreateAsync(admin, name, name + "@example.com", "User")),
                    "前提: 利用者を作れること");

                List<IdPClient> clients = new List<IdPClient>();

                try
                {
                    ClientRegistration reg = Flows.Registration(admin, KnownClients.MvcSample);

                    r.Step("(1) 別々のセッションから、scope を変えて同時に要求する");

                    for (int i = 0; i < 8; i++)
                    {
                        IdPClient client = this.Client(targetKey);
                        clients.Add(client);

                        Assert.True(await client.TrySignInAsync(name, password),
                            "前提: 使い捨ての利用者でサインインできること");
                    }

                    List<Task<AuthZResponse>> requests = new List<Task<AuthZResponse>>();

                    for (int i = 0; i < clients.Count; i++)
                    {
                        requests.Add(Flows.AuthorizeCodeAsync(
                            clients[i], reg, (i % 2 == 0) ? "openid email" : "openid profile",
                            "state-" + i.ToString(), "nonce-" + i.ToString(), reg.RedirectUri));
                    }

                    AuthZResponse[] results = await Task.WhenAll(requests);

                    r.VerifyEqual("**どの要求も code を受け取る**", "8",
                        results.Count(x => x.Parameters != null && x.Parameters.ContainsKey("code")).ToString());

                    r.Step("(2) 両方の scope を、同意画面なしで要求する");

                    AuthZResponse none = await Flows.AuthorizeCodeAsync(
                        clients[0], reg, "openid email profile", "state-none", "nonce-none", reg.RedirectUri,
                        new Dictionary<string, string>() { { "prompt", "none" } });

                    r.Verify("**どの scope も消えていない**",
                        none.Parameters != null && none.Parameters.ContainsKey("code"),
                        "code", (none.Parameters != null && none.Parameters.ContainsKey("error"))
                            ? "**" + none.Parameters["error"] + "**" : "code");
                }
                finally
                {
                    clients.ForEach(x => x.Dispose());
                    await UsersAdmin.DeleteByUserNameAsync(admin, name);
                }

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>この配備の設定値（環境変数が構成ファイルより強い）</summary>
        /// <param name="key">設定キー</param>
        /// <param name="fallback">読めなかったときの値</param>
        /// <returns>値</returns>
        private static int SettingOf(IdPClient client, string key, int fallback)
        {
            string value = Environment.GetEnvironmentVariable(key);

            if (string.IsNullOrEmpty(value))
            {
                value = client.Config.Get(key);
            }

            int parsed = 0;
            return int.TryParse(value ?? "", out parsed) ? parsed : fallback;
        }

        /// <summary>この配備で `on` になっているか（環境変数が構成ファイルより強い）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="key">設定キー</param>
        /// <returns>`on` なら true（読めなければ false）</returns>
        /// <remarks>
        /// **`on` と比べる** — **`Config.UseForwardedHeaders` がそうしている**ため。
        /// **`true` では効かない**（#279 の設定は `on` / `off`。
        /// **他の真偽設定は `true` / `false` なので、ここを混じると
        /// 「黙って何も起きない」**。実測で踏んだ）。
        /// **判定を `Config` 側とずらすと、Skip すべきときに走って落ちる。**
        /// </remarks>
        private static bool IsOn(IdPClient client, string key)
        {
            string value = Environment.GetEnvironmentVariable(key);

            if (string.IsNullOrEmpty(value))
            {
                value = client.Config.Get(key);
            }

            return string.Equals(value ?? "", "on", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>`/revoke` を、指定の資格情報で叩く</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **`/revoke` はクライアント認証だけを見る口**である
        /// （**知らないトークンでも、認証が通れば HTTP 200**。RFC 7009 §2.2）。
        /// **だから「認証が通ったか」だけを測れる。**
        /// </remarks>
        private static Task<JsonResponse> RevokeAsync(
            IdPClient client, string clientId, string clientSecret)
        {
            return client.RevokeAsync(new Dictionary<string, string>()
            {
                { "token", "rt3054-dummy-token" },
                { "client_id", clientId },
                { "client_secret", clientSecret }
            });
        }

        /// <summary>`/revoke` を、指定の送信元から叩く（#305 の段階 4）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret</param>
        /// <param name="ipAddress">名乗る送信元</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **`X-Forwarded-For` で送信元を名乗る。**
        /// **`UseForwardedHeaders` を有効にした net10.0 版でだけ効く**
        /// （**無効なら、どの回も接続元のまま**で、鍵が分かれない）。
        /// </remarks>
        private static Task<JsonResponse> RevokeFromAsync(
            IdPClient client, string clientId, string clientSecret, string ipAddress)
        {
            return client.PostJsonAsync("/revoke",
                new Dictionary<string, string>()
                {
                    { "token", "rt3057-dummy-token" },
                    { "client_id", clientId },
                    { "client_secret", clientSecret }
                },
                new Dictionary<string, string>()
                {
                    { "X-Forwarded-For", ipAddress }
                });
        }

        /// <summary>`/token` を `grant_type=password` で叩く（#305 の段階 4）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="reg">クライアント登録（認証は、どの回も正しい秘密で通す）</param>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        private static Task<JsonResponse> PasswordGrantAsync(
            IdPClient client, ClientRegistration reg, string userName, string password)
        {
            return client.TokenAsync(new Dictionary<string, string>()
            {
                { "grant_type", "password" },
                { "username", userName },
                { "password", password },
                { "scope", "email" },
                { "client_id", reg.ClientId },
                { "client_secret", reg.ClientSecret }
            });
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
