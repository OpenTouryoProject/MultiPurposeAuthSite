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
//* クラス名        ：RefreshTokenAbsoluteExpiryTests
//* クラス日本語名  ：RT-556 refresh_token の絶対の期限（入れ替えても延びない）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規（#556）
//**********************************************************************************

using System;
using System.Text.Json;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Issues</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-556 入れ替える（ローテーションする）登録の refresh_token は、一族の最初の発行から数える絶対の期限を持つ（ASVS 5.0.0 10.4.8。#556）。
    /// </summary>
    /// <remarks>
    /// **以前は、行ごとの期限（作ってから 14 日）だけで、更新のたびに作り直すので、14 日の内に更新を続ければ、いつまでも使えた。**
    /// **寿命は日の単位**なので、期限を過ぎて断ることは単体テスト（`RefreshTokenAbsoluteExpiryTests`）で測り、
    /// ここでは、**照会（`/introspect`）の `exp` が、入れ替えても変わらないこと**を測る。
    /// **クラス名に `LifetimeTests` を含めない**（既定の通しから外れる）。
    /// </remarks>
    public class RefreshTokenAbsoluteExpiryTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public RefreshTokenAbsoluteExpiryTests(ITestOutputHelper output) : base(output) { }

        /// <summary>既定の期限（`OAuth2RefreshTokenExpireTimeSpanFromDays` の既定。14 日）</summary>
        private static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(14);

        /// <summary>一族の最初の発行の時刻のクレーム（サーバの `Const.RefreshFamilyIssuedAtClaim`）</summary>
        private const string FamilyIssuedAtClaim = "urn:mpas:refresh_family_issued_at";

        /// <summary>RT-556.1 入れ替えても、refresh_token の照会の exp（絶対の期限）は変わらない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT55601_入れ替えてもrefresh_tokenの絶対の期限は延びない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                TestReport r = this.Report("RT-556.1",
                    "入れ替える登録の refresh_token は、**照会（`/introspect`）の `exp` が一族の最初の発行 ＋ 期限で、更新で入れ替えても変わらない**",
                    "**refresh_token は、スライディングの期限を使うときも、絶対の期限を持つ**（ASVS 5.0.0 10.4.8）。"
                    + "**以前は行ごとの期限（作ってから 14 日）だけで、14 日の内に更新を続ければ、いつまでも使えた**（照会は `exp` を返さなかった）。"
                    + "**期限を過ぎて断ることは、単体テスト `RefreshTokenAbsoluteExpiryTests` で測る**（寿命は日の単位）。"
                    + "期限は既定の 14 日（`OAuth2RefreshTokenExpireTimeSpanFromDays`）を前提にする。",
                    "ASVS 5.0.0 10.4.8 / RFC 7662 §2.2 / #556");

                r.Target("client_name=" + KnownClients.MvcSample + "（normal。入れ替える登録）。POST /token（grant_type=refresh_token）と POST /introspect");

                r.Step("(1) 認可コードのフローで refresh_token を得て、照会する");

                long before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                JsonResponse token = await Flows.RunAuthorizationCodeFlowAsync(client, KnownClients.MvcSample);

                long after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                Assert.False(string.IsNullOrEmpty(token.RefreshToken), "前提: refresh_token が返ること");

                JsonResponse first = await Flows.IntrospectAsync(client, reg, token.RefreshToken, "refresh_token");

                r.VerifyEqual("active が true", "true", (first.String("active") ?? "なし").ToLower());
                r.VerifyEqual("exp の型（JSON の数値）", JsonValueKind.Number.ToString(), first.KindOf("exp").ToString());

                string firstExp = first.String("exp") ?? "（無い）";
                long.TryParse(firstExp, out long expValue);

                long low = before + (long)DefaultLifetime.TotalSeconds;
                long high = after + (long)DefaultLifetime.TotalSeconds;

                r.Verify("exp は、最初の発行 ＋ 14 日（発行の前後の時刻の間）",
                    low - 1 <= expValue && expValue <= high + 1,
                    low + "〜" + high, firstExp);

                r.Verify("照会の応答に、一族の最初の発行の時刻のクレームを出さない",
                    first.String(FamilyIssuedAtClaim) == null,
                    "出さない", first.String(FamilyIssuedAtClaim) ?? "出さない");

                string current = token.RefreshToken;

                for (int i = 1; i <= 2; i++)
                {
                    r.Step("(" + (i + 1) + ") 2 秒待ってから更新し（" + i + " 回目）、新しい refresh_token を照会する");

                    //  **行ごとの期限なら、作り直した行の時刻だけ延びる**（秒の単位で違いが見えるように待つ）
                    await Task.Delay(TimeSpan.FromSeconds(2));

                    JsonResponse refreshed = await Flows.RefreshAsync(client, reg, current);

                    r.VerifyEqual(i + " 回目の更新は通る（HTTP 200）", "200", ((int)refreshed.StatusCode).ToString());

                    Assert.False(string.IsNullOrEmpty(refreshed.RefreshToken), "前提: 入れ替えた refresh_token が返ること");

                    r.Verify(i + " 回目の更新で、refresh_token が入れ替わる",
                        refreshed.RefreshToken != current, "入れ替わる", refreshed.RefreshToken != current ? "入れ替わる" : "**同じ**");

                    r.Verify(i + " 回目の更新で得た access_token に、一族の最初の発行の時刻のクレームが載らない",
                        Jwt.String(Jwt.Payload(refreshed.AccessToken), FamilyIssuedAtClaim) == null,
                        "載らない", Jwt.String(Jwt.Payload(refreshed.AccessToken), FamilyIssuedAtClaim) ?? "載らない");

                    current = refreshed.RefreshToken;

                    JsonResponse introspected = await Flows.IntrospectAsync(client, reg, current, "refresh_token");

                    r.VerifyEqual(i + " 回目の更新の後も active が true", "true", (introspected.String("active") ?? "なし").ToLower());
                    r.VerifyEqual(i + " 回目の更新の後の exp は、最初の exp と同じ（延びない）", firstExp, introspected.String("exp") ?? "（無い）");
                }

                r.Done();
            }
        }
    }
}
