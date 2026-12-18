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
//* クラス日本語名  ：refresh_token の絶対の期限（RefreshTokenProvider）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/17  玄人 幸道         新規作成（#556）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading;

using MultiPurposeAuthSite.TokenProviders;

using Newtonsoft.Json.Linq;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `RefreshTokenProvider` の絶対の期限（E2E は、入れ替えても照会の `exp` が変わらないことを測る（`RT-556.1`）。
    /// 寿命は日の単位なので、ここでは、期限を過ぎたら「無い」とする判定と、預ける値への時刻の書き外しを測る）
    /// </summary>
    public class RefreshTokenAbsoluteExpiryTests : IDisposable
    {
        /// <summary>保管を使うテストの設定（mem。期限は既定の 14 日）</summary>
        private static void UseMemoryStore()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "EnableRefreshToken", "true" },
                { "OAuth2RefreshTokenExpireTimeSpanFromDays", "14" },
                { "OAuth2AccessTokenExpireTimeSpanFromMinutes", "60" }
            });
        }

        /// <summary>後片付け（ほかのテストに設定を残さない）</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>一族の最初の発行から期限を過ぎた refresh_token は、行が新しくても、更新（Receive）でも照会（Refer）でも「無い」</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 最初の発行から期限を過ぎたら更新も照会も無い()
        {
            RefreshTokenAbsoluteExpiryTests.UseMemoryStore();

            //  **行は今作る**（行ごとの期限の内）が、一族の最初の発行は 15 日前
            string expired = RefreshTokenProvider.Create("{\"sub\":\"u\"}", Guid.NewGuid().ToString("N"),
                DateTimeOffset.UtcNow.AddDays(-15).ToUnixTimeSeconds());

            Assert.Equal("", RefreshTokenProvider.Refer(expired, out DateTimeOffset? expiresAt));
            Assert.Null(expiresAt);
            Assert.Equal("", RefreshTokenProvider.Receive(expired, out string _, out long? _));

            //  対照：最初の発行が 13 日前なら使え、照会は最初の発行 ＋ 14 日を返し、入れ替えは時刻を引き継ぐ
            long issuedAt = DateTimeOffset.UtcNow.AddDays(-13).ToUnixTimeSeconds();
            string live = RefreshTokenProvider.Create("{\"sub\":\"u\"}", Guid.NewGuid().ToString("N"), issuedAt);

            Assert.Equal("{\"sub\":\"u\"}", RefreshTokenProvider.Refer(live, out expiresAt));
            Assert.Equal(issuedAt + (long)Lifetime.TotalSeconds, expiresAt.Value.ToUnixTimeSeconds());

            Assert.Equal("{\"sub\":\"u\"}", RefreshTokenProvider.Receive(live, out string familyId, out long? carried));
            Assert.Equal(issuedAt, carried);

            string rotated = RefreshTokenProvider.Create("{\"sub\":\"u\"}", familyId, carried);

            RefreshTokenProvider.Refer(rotated, out DateTimeOffset? rotatedExpiresAt);
            Assert.Equal(expiresAt, rotatedExpiresAt);
        }

        /// <summary>期限を過ぎた後でも、使用済みの refresh_token が出されたら、一族（同じ認可の access_token も）を失効させる（再利用の検知が先）</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / RFC 6749 §10.4 / #556 / #421")]
        public void 期限を過ぎた後の再利用でも一族を失効させる()
        {
            RefreshTokenAbsoluteExpiryTests.UseMemoryStore();

            string familyId = Guid.NewGuid().ToString("N");

            //  **最初の発行を「期限の 3 秒前」にし、使ってから期限を過ぎるのを待つ**
            long issuedAt = DateTimeOffset.UtcNow.Add(-Lifetime).AddSeconds(3).ToUnixTimeSeconds();

            string first = RefreshTokenProvider.Create("{\"sub\":\"u\"}", familyId, issuedAt);

            Assert.Equal("{\"sub\":\"u\"}", RefreshTokenProvider.Receive(first, out string _, out long? carried));
            RefreshTokenProvider.Create("{\"sub\":\"u\"}", familyId, carried);

            Assert.False(RevocationProvider.IsAuthorizationRevoked(familyId));

            Thread.Sleep(TimeSpan.FromSeconds(5));

            Assert.Equal("", RefreshTokenProvider.Receive(first, out string _, out long? _));
            Assert.True(RevocationProvider.IsAuthorizationRevoked(familyId));
        }

        /// <summary>引き継ぐ時刻が無い（null）ときは、発行の時刻を最初の発行とする（#556 の前に出した、時刻を持たない値を入れ替えるとき）</summary>
        /// <remarks>時刻を持たない行そのものは、公開の口からは作れないので測らない（`SplitFamilyIssuedAt` が null を返すことは別のテストで測る）</remarks>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 引き継ぐ時刻が無ければ発行の時刻を最初の発行とする()
        {
            RefreshTokenAbsoluteExpiryTests.UseMemoryStore();

            long before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            string legacy = RefreshTokenProvider.Create("{\"sub\":\"u\"}", Guid.NewGuid().ToString("N"), null);

            Assert.Equal("{\"sub\":\"u\"}", RefreshTokenProvider.Receive(legacy, out string _, out long? carried));

            long after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Assert.True(carried.HasValue && before - 1 <= carried.Value && carried.Value <= after);
        }

        /// <summary>期限（既定の 14 日）</summary>
        private static readonly TimeSpan Lifetime = TimeSpan.FromDays(14);

        /// <summary>一族の最初の発行の時刻のクレーム</summary>
        private const string Claim = "urn:mpas:refresh_family_issued_at";

        /// <summary>一族の最初の発行から期限の内なら true、期限ちょうど・過ぎたら false</summary>
        /// <param name="ageSeconds">最初の発行からの経過（秒）</param>
        /// <param name="expected">期限の内か</param>
        [Theory]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        [InlineData(0L, true)]
        [InlineData(13L * 24 * 60 * 60, true)]
        [InlineData(14L * 24 * 60 * 60 - 1, true)]
        [InlineData(14L * 24 * 60 * 60, false)]
        [InlineData(15L * 24 * 60 * 60, false)]
        [InlineData(-60L, true)]
        public void 最初の発行から期限を過ぎたら期限の外(long ageSeconds, bool expected)
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1800000000);

            Assert.Equal(expected, RefreshTokenProvider.IsWithinAbsoluteLimit(
                now.ToUnixTimeSeconds() - ageSeconds, now, Lifetime));
        }

        /// <summary>最初の発行の時刻を持たない値（#556 の前に出したもの）は、絶対の期限で断らない</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 時刻を持たない値は絶対の期限で断らない()
        {
            Assert.True(RefreshTokenProvider.IsWithinAbsoluteLimit(null, DateTimeOffset.UtcNow, Lifetime));
        }

        /// <summary>書いた時刻は外すと戻り、外した値にクレームは残らず、ほかのクレーム（日付の形の文字列も）は変わらない</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 書いた時刻は外すと戻りほかのクレームは変わらない()
        {
            string payload = "{\"sub\":\"u\",\"state\":\"2026-11-06T00:00:00Z\",\"urn:oauth:scope\":[\"openid\"]}";

            string written = RefreshTokenProvider.WithFamilyIssuedAt(payload, 1800000000);

            Assert.Equal(1800000000L, (long)JObject.Parse(written)[Claim]);

            string split = RefreshTokenProvider.SplitFamilyIssuedAt(written, out long? issuedAt);

            Assert.Equal(1800000000L, issuedAt);
            Assert.Null(JObject.Parse(split)[Claim]);
            Assert.Equal(payload, split);
        }

        /// <summary>時刻の無い値は、そのまま返し、時刻は null</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 時刻の無い値はそのまま()
        {
            string payload = "{\"sub\":\"u\"}";

            Assert.Equal(payload, RefreshTokenProvider.SplitFamilyIssuedAt(payload, out long? issuedAt));
            Assert.Null(issuedAt);
        }

        /// <summary>整数でない時刻は、外して null にする（読めない時刻で絶対の期限を延ばさないが、access_token にも載せない）</summary>
        [Fact]
        [Basis("ASVS 5.0.0 10.4.8 / #556")]
        public void 整数でない時刻は外してnull()
        {
            string split = RefreshTokenProvider.SplitFamilyIssuedAt(
                "{\"sub\":\"u\",\"" + Claim + "\":\"1800000000\"}", out long? issuedAt);

            Assert.Null(issuedAt);
            Assert.Null(JObject.Parse(split)[Claim]);
        }

        /// <summary>JSON のオブジェクトでない値は、書くときも外すときも、そのまま返す</summary>
        /// <param name="payload">payload</param>
        [Theory]
        [Basis("#556")]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("not json")]
        [InlineData("[1,2]")]
        public void オブジェクトでない値はそのまま(string payload)
        {
            Assert.Equal(payload, RefreshTokenProvider.WithFamilyIssuedAt(payload, 1800000000));
            Assert.Equal(payload, RefreshTokenProvider.SplitFamilyIssuedAt(payload, out long? issuedAt));
            Assert.Null(issuedAt);
        }
    }
}
