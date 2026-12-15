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
//* クラス名        ：IdFederationAuthTimeTests
//* クラス日本語名  ：IdFederationAuthTime の単体テスト（ID 連携の後の auth_time の決め方と、上流の認証時刻の読み方）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規作成（#563）
//**********************************************************************************

using System;
using System.Xml;

using MultiPurposeAuthSite.Util.IdP;

using Newtonsoft.Json.Linq;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `IdFederationAuthTime` の、ID 連携の後の auth_time の決め方と、上流の認証時刻の読み方（#563）
    /// </summary>
    /// <remarks>
    /// **E2E（`RT-563.*`）は Keycloak の応答で測る。** 上流が時刻を返さない・未来の時刻・`AuthnStatement` が 2 つ、は Keycloak では作れないので、ここで測る。
    /// </remarks>
    public class IdFederationAuthTimeTests
    {
        private static readonly DateTime Now = new DateTime(2026, 12, 15, 3, 0, 0, DateTimeKind.Utc);

        /// <summary>再認証を求めていなければ、上流の時刻を使い、無ければ今</summary>
        [Fact]
        [Basis("OIDC Core 1.0 §2 / #563（設計：IdFederationAuthTime の remarks の表）")]
        public void 再認証を求めていなければ上流の時刻か今を使う()
        {
            DateTime upstream = Now.AddHours(-3);

            Assert.Equal(IdFederationAuthTime.Decision.UseUpstream, IdFederationAuthTime.Decide(upstream, null, Now, out DateTime a));
            Assert.Equal(upstream, a);

            Assert.Equal(IdFederationAuthTime.Decision.UseNow, IdFederationAuthTime.Decide(null, null, Now, out DateTime b));
            Assert.Equal(Now, b);
        }

        /// <summary>上流の時刻が今より後なら、今にする</summary>
        [Fact]
        [Basis("OIDC Core 1.0 §2 / #563（設計：IdFederationAuthTime.Decide）")]
        public void 上流の時刻が未来なら今にする()
        {
            Assert.Equal(IdFederationAuthTime.Decision.UseUpstream, IdFederationAuthTime.Decide(Now.AddMinutes(5), null, Now, out DateTime a));
            Assert.Equal(Now, a);
        }

        /// <summary>再認証を求めたら、求めた時刻（から時計のずれを引いた時刻）より前の上流の認証と、時刻の無い応答を断る</summary>
        [Fact]
        [Basis("OWASP ASVS 5.0.0 6.8.4 / #563（設計：IdFederationAuthTime の remarks の表）")]
        public void 再認証を求めたら古い認証と時刻の無い応答を断る()
        {
            DateTime asked = Now.AddMinutes(-1);

            Assert.Equal(IdFederationAuthTime.Decision.RefuseNoAuthTime, IdFederationAuthTime.Decide(null, asked, Now, out _));
            Assert.Equal(IdFederationAuthTime.Decision.RefuseStale,
                IdFederationAuthTime.Decide(asked.AddSeconds(-IdFederationAuthTime.ClockSkewSeconds - 1), asked, Now, out _));
            Assert.Equal(IdFederationAuthTime.Decision.UseUpstream,
                IdFederationAuthTime.Decide(asked.AddSeconds(-IdFederationAuthTime.ClockSkewSeconds), asked, Now, out _));
            Assert.Equal(IdFederationAuthTime.Decision.UseUpstream, IdFederationAuthTime.Decide(Now.AddSeconds(-5), asked, Now, out _));
        }

        /// <summary>ID トークンの auth_time は、数値と数字の文字列を読み、ほかは読まない</summary>
        /// <param name="json">payload</param>
        /// <param name="expected">読めた秒（読めなければ null）</param>
        [Fact]
        [Basis("#563（設計：IdFederationAuthTime.FreshReAuthAskedAt の remarks。認可エンドポイントの印の有効な長さと同じ）")]
        public void 古い再認証の印は見ない()
        {
            Assert.Equal(Now.AddMinutes(-9), IdFederationAuthTime.FreshReAuthAskedAt(Now.AddMinutes(-9), Now));
            Assert.Equal(Now.AddMinutes(-10), IdFederationAuthTime.FreshReAuthAskedAt(Now.AddMinutes(-10), Now));
            Assert.Null(IdFederationAuthTime.FreshReAuthAskedAt(Now.AddMinutes(-10).AddSeconds(-1), Now));
            Assert.Null(IdFederationAuthTime.FreshReAuthAskedAt(null, Now));
        }

        [Theory]
        [Basis("OIDC Core 1.0 §2（auth_time は JSON の数値）/ #563")]
        [InlineData("{\"auth_time\":1797304800}", 1797304800L)]
        [InlineData("{\"auth_time\":\"1797304800\"}", 1797304800L)]
        [InlineData("{\"auth_time\":1797304800.7}", 1797304800L)]
        [InlineData("{}", null)]
        [InlineData("{\"auth_time\":null}", null)]
        [InlineData("{\"auth_time\":\"x\"}", null)]
        [InlineData("{\"auth_time\":-1}", null)]
        [InlineData("{\"auth_time\":{\"a\":1}}", null)]
        public void IDトークンのauth_timeを読む(string json, long? expected)
        {
            DateTime? t = IdFederationAuthTime.FromIdToken(JObject.Parse(json));

            Assert.Equal(expected, t.HasValue ? new DateTimeOffset(t.Value).ToUnixTimeSeconds() : (long?)null);
        }

        /// <summary>SAML2 の応答の AuthnInstant は、Response の直下のちょうど 1 つの Assertion の、ちょうど 1 つの AuthnStatement から読む</summary>
        /// <param name="assertions">Response の直下に置く Assertion の XML</param>
        /// <param name="expected">読めた時刻（ISO 8601。読めなければ null）</param>
        [Theory]
        [Basis("SAML Core 2.7.2 / #563（設計：IdFederationAuthTime.FromSaml2Response の remarks）")]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement AuthnInstant=\"2026-12-15T02:00:00Z\"/></saml:Assertion>", "2026-12-15T02:00:00Z")]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement AuthnInstant=\"2026-12-15T02:00:00.123Z\"/></saml:Assertion>", "2026-12-15T02:00:00.123Z")]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement/></saml:Assertion>", null)]
        [InlineData("<saml:Assertion ID=\"a\"></saml:Assertion>", null)]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement AuthnInstant=\"2026-12-15T02:00:00Z\"/><saml:AuthnStatement AuthnInstant=\"2026-12-15T01:00:00Z\"/></saml:Assertion>", null)]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement AuthnInstant=\"2026-12-15T02:00:00Z\"/></saml:Assertion><saml:Assertion ID=\"b\"><saml:AuthnStatement AuthnInstant=\"2026-12-15T01:00:00Z\"/></saml:Assertion>", null)]
        [InlineData("<saml:Assertion ID=\"a\"><saml:AuthnStatement AuthnInstant=\"x\"/></saml:Assertion>", null)]
        public void SAML2の応答のAuthnInstantを読む(string assertions, string expected)
        {
            XmlDocument doc = new XmlDocument();
            doc.LoadXml("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"r\">"
                + assertions + "</samlp:Response>");

            DateTime? t = IdFederationAuthTime.FromSaml2Response(doc);

            Assert.Equal(expected == null ? (DateTime?)null : DateTime.Parse(expected, null, System.Globalization.DateTimeStyles.AdjustToUniversal), t);
        }
    }
}
