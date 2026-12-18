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
//* クラス名        ：IdFederationIssRequirementTests
//* クラス日本語名  ：ID 連携の上流の認可応答に iss を求めるか（IdFederationIssRequirement）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規作成（#549）
//**********************************************************************************

using System.Threading.Tasks;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.TokenProviders;

using Newtonsoft.Json.Linq;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `IdFederationIssRequirement`（E2E は、同梱の上流で `iss` を消した応答を断ることを測る（`RT-549.1`）。
    /// ここでは、設定と Discovery の広告の組み合わせ・Discovery の読み方・設定の値の読み方を測る）
    /// </summary>
    public class IdFederationIssRequirementTests
    {
        /// <summary>設定が在れば設定に従い、無ければ Discovery の広告に従い、どちらも分からなければ求めない</summary>
        /// <param name="configured">設定（null は未設定）</param>
        /// <param name="advertised">広告（null は分からない）</param>
        /// <param name="expected">求めるか</param>
        [Theory]
        [InlineData(true, null, true)]
        [InlineData(true, false, true)]
        [InlineData(false, true, false)]
        [InlineData(false, null, false)]
        [InlineData(null, true, true)]
        [InlineData(null, false, false)]
        [InlineData(null, null, false)]
        [Basis("RFC 9207 §2.4（設定か、上流のメタデータで iss を返すと分かっている上流） / 設計：IdFederationIssRequirement の XML コメント（分からなければ従来どおり求めない） / #549")]
        public void 設定が先で無ければ広告に従う(bool? configured, bool? advertised, bool expected)
        {
            Assert.Equal(expected, IdFederationIssRequirement.Decide(configured, advertised));
        }

        /// <summary>上流の登録に設定が在れば、Discovery を読まずに設定に従う（読めない URL の上流で測る）</summary>
        /// <param name="configured">設定</param>
        /// <returns>Task</returns>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        [Basis("RFC 9207 §2.4（クライアントの設定で iss を返すと分かっている上流） / 設計：IdFederationIssRequirement の XML コメント（設定が先） / #549")]
        public async Task 設定が在ればDiscoveryを読まずに従う(bool configured)
        {
            //  **Discovery の URL は、読みに行けば必ず失敗する値**（設定が先でなければ、false に倒れる）。
            IdFederationUpstream upstream = new IdFederationUpstream()
            {
                Key = "unit", Protocol = IdFederationUpstream.Oidc, Enabled = true,
                Issuer = "https://op.example",
                DiscoveryUrl = "http://unreachable.invalid/.well-known/openid-configuration",
                RequireAuthorizationResponseIss = configured
            };

            Assert.Equal(configured, await IdFederationIssRequirement.RequiresAsync(upstream));
        }

        /// <summary>設定が無く、Discovery の URL を使えない上流（https でもループバックでもない）は、求めない</summary>
        /// <returns>Task</returns>
        [Fact]
        [Basis("設計：IdFederationIssRequirement の XML コメント（分からなければ従来どおり求めない） / #549")]
        public async Task 設定が無くDiscoveryを使えなければ求めない()
        {
            IdFederationUpstream upstream = new IdFederationUpstream()
            {
                Key = "unit", Protocol = IdFederationUpstream.Oidc, Enabled = true,
                Issuer = "https://op.example",
                DiscoveryUrl = "http://unreachable.invalid/.well-known/openid-configuration"
            };

            Assert.False(await IdFederationIssRequirement.RequiresAsync(upstream));
            Assert.False(await IdFederationIssRequirement.RequiresAsync(null));
        }

        /// <summary>Discovery の広告を読む（issuer が違えば使わない。項目が無い・真偽でなければ false）</summary>
        /// <param name="json">Discovery の JSON</param>
        /// <param name="expected">広告の値（"null" は使わない）</param>
        [Theory]
        [InlineData("{\"issuer\":\"https://op.example\",\"authorization_response_iss_parameter_supported\":true}", "true")]
        [InlineData("{\"issuer\":\"https://op.example\",\"authorization_response_iss_parameter_supported\":false}", "false")]
        [InlineData("{\"issuer\":\"https://op.example\"}", "false")]
        [InlineData("{\"issuer\":\"https://op.example\",\"authorization_response_iss_parameter_supported\":\"true\"}", "false")]
        [InlineData("{\"issuer\":\"https://other.example\",\"authorization_response_iss_parameter_supported\":true}", "null")]
        [InlineData("{\"issuer\":[\"https://op.example\"],\"authorization_response_iss_parameter_supported\":true}", "null")]
        [InlineData("{\"authorization_response_iss_parameter_supported\":true}", "null")]
        [Basis("RFC 9207 §3（authorization_response_iss_parameter_supported。省けば false） / 設計：IdFederationIssRequirement の XML コメント（issuer が違えば使わない） / #549")]
        public void Discoveryの広告を読む(string json, string expected)
        {
            bool? actual = IdFederationIssRequirement.ReadAdvertised(JObject.Parse(json), "https://op.example");

            Assert.Equal(expected, actual.HasValue ? actual.Value.ToString().ToLower() : "null");
        }

        /// <summary>JSON が無い・期待する issuer が空なら、使わない</summary>
        [Fact]
        [Basis("設計：IdFederationIssRequirement の XML コメント / #549")]
        public void JSONか期待するissuerが無ければ使わない()
        {
            Assert.Null(IdFederationIssRequirement.ReadAdvertised(null, "https://op.example"));
            Assert.Null(IdFederationIssRequirement.ReadAdvertised(
                JObject.Parse("{\"issuer\":\"\",\"authorization_response_iss_parameter_supported\":true}"), ""));
        }

        /// <summary>設定の値は、空なら未設定、読めない値は true（求める側）</summary>
        /// <param name="value">設定の値</param>
        /// <param name="expected">読んだ値（"null" は未設定）</param>
        [Theory]
        [InlineData(null, "null")]
        [InlineData("", "null")]
        [InlineData("true", "true")]
        [InlineData("True", "true")]
        [InlineData("false", "false")]
        [InlineData("yes", "true")]
        [Basis("設計：IdFederationUpstreams.OptionalBool の XML コメント（読めない値は true。綴り違いで黙って緩めない） / #549")]
        public void 設定の値の読み方(string value, string expected)
        {
            bool? actual = IdFederationUpstreams.OptionalBool(value);

            Assert.Equal(expected, actual.HasValue ? actual.Value.ToString().ToLower() : "null");
        }
    }
}
