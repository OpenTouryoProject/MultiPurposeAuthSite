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
//* クラス名        ：UnguessableValueShapeTests
//* クラス日本語名  ：RT-647 推測できないはずの値を、暗号論的な乱数の 160 ビットで作る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/02  玄人 幸道         新規（#647）
//**********************************************************************************

using System;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-647 推測できないはずの値（OP のセッションの値・認可コード・ID 連携の `nonce`）を、暗号論的な乱数の 160 ビットで作る（#647）。
    /// </summary>
    /// <remarks>
    /// **OWASP ASVS 5.0.0 11.5.1 は、推測できないはずの値を、暗号論的な乱数から 128 ビット以上で作ることを求め、UUID はこれを満たさないとする。**
    /// **以前は、OP のセッションの値が UUID 1 つ、認可コードが UUID 2 つ分、ID 連携で上流へ送る `nonce` が英数字 20 文字（約 119 ビット）だった。**
    /// **いまは `RandomToken`（160 ビットを、小文字の base32 の 32 文字で表す。#541）で作る。**
    ///
    /// **乱数の質は外から測れない**ので、**値の形（字母と長さ）で、作り方が変わったことを測る**（`RT-541.1` と同じ考え）。
    /// **外から見えない値（セッションの記録の識別子・STS 専用モードの影の行の SecurityStamp）は、形を測っていない**
    /// （保護した認証 Cookie の中とストアの中にだけ在る）。働くことは、セッションの一覧・サインアウト・STS 専用モードの E2E が測る。
    /// </remarks>
    public class UnguessableValueShapeTests : TargetTestBase
    {
        /// <summary>160 ビットを表す、小文字の base32 の 32 文字</summary>
        private static readonly Regex Base32Of160Bits = new Regex("^[a-z2-7]{32}$");

        /// <summary>認可要求の URL の `nonce`</summary>
        private static readonly Regex NonceInQuery = new Regex("[?&]nonce=([^&#]*)");

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public UnguessableValueShapeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-647.1 OP のセッションの値と認可コードが、160 ビットの base32 の形</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT647_1_OPのセッションの値と認可コードは160ビットのbase32(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-647.1",
                    "**OP のセッションの値（Cookie `op_session`）と認可コードが、160 ビットを表す小文字の base32（32 文字）である**",
                    "**推測できないはずの値を、暗号論的な乱数から 128 ビット以上で作る**（UUID はこれを満たさない）。"
                    + "**以前は、OP のセッションの値が UUID 1 つ、認可コードが UUID 2 つ分（64 桁の 16 進）だった。**"
                    + "乱数の質は外から測れないので、値の形で作り方を確かめる。",
                    "OWASP ASVS 5.0.0 11.5.1 / RFC 6749 §10.10 / #647");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                r.Target("GET /authorize（client_name=" + KnownClients.MvcSample + "）");

                r.Step("(1) 認可要求を送り、認可コードを得る（OP のセッションの値は、認可要求かサインインで作られる）");

                AuthZResponse authz = await Flows.AuthorizeCodeAsync(
                    client, reg, "openid email", "state-rt6471", "nonce-rt6471", reg.RedirectUri);

                Assert.False(string.IsNullOrEmpty(authz.Code), "前提: 認可コードが返ること（" + authz.ToString() + "）");

                UnguessableValueShapeTests.VerifyShape(r, "認可コード", authz.Code);

                r.Step("(2) ブラウザが持つ OP のセッションの値を見る");

                string opSession = client.OpSessionCookie();

                Assert.False(string.IsNullOrEmpty(opSession), "前提: OP のセッションの Cookie が在ること");

                UnguessableValueShapeTests.VerifyShape(r, "OP のセッションの値", opSession);

                r.Done();
            }
        }

        /// <summary>RT-647.2 ID 連携で上流へ送る nonce が、160 ビットの base32 の形</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT647_2_ID連携で上流へ送るnonceは160ビットのbase32(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                string upstream = await IdFederation.SkipIfUpstreamIsDownAsync(client);

                TestReport r = this.Report("RT-647.2",
                    "**ID 連携（RP の役）で上流の認可要求に付ける `nonce` が、160 ビットを表す小文字の base32（32 文字）である**",
                    "**`nonce` は推測できない値でなければならない**（上流の ID トークンの再送を防ぐ）。"
                    + "**以前は英数字 20 文字（約 119 ビット）で、128 ビットに届かなかった。**"
                    + "乱数の質は外から測れないので、値の形で作り方を確かめる。",
                    "OWASP ASVS 5.0.0 11.5.1 / OIDC Core 1.0 §15.5.2 / #647");

                r.Target(client.Target.DisplayName + " → 上流 " + upstream);

                r.Step("(1) 下流で「ID連携でサインイン」を押し、上流への認可要求の URL を得る");

                FederationResult fed = await IdFederation.FederateAsync(client, TestEnv.TestUserName(targetKey));

                Assert.False(string.IsNullOrEmpty(fed.AuthorizeUrl), "前提: 上流の認可要求の形を得られること");

                Match m = UnguessableValueShapeTests.NonceInQuery.Match(fed.AuthorizeUrl);

                Assert.True(m.Success, "前提: 上流の認可要求に nonce が在ること");

                UnguessableValueShapeTests.VerifyShape(r, "上流へ送る nonce", Uri.UnescapeDataString(m.Groups[1].Value));

                r.Done();
            }
        }

        /// <summary>値が、160 ビットを表す小文字の base32 の 32 文字かを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="what">値の名前</param>
        /// <param name="value">値</param>
        private static void VerifyShape(TestReport r, string what, string value)
        {
            //  **値そのものは報告に書かない**（引き換え・なりすましに使える値なので、長さと字母の判定だけを書く）。
            bool ok = UnguessableValueShapeTests.Base32Of160Bits.IsMatch(value ?? "");

            r.Verify(what + " : 小文字の base32 の 32 文字（160 ビット）", ok,
                "[a-z2-7]{32}",
                ok ? "[a-z2-7]{32}" : "**違う形**（" + (value ?? "").Length + " 文字・"
                    + (Regex.IsMatch(value ?? "", "^[0-9a-f]+$") ? "16 進" : "そのほか") + "）");
        }
    }
}
