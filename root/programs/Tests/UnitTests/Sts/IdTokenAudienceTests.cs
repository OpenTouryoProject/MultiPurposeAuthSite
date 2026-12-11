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
//* クラス名        ：IdTokenAudienceTests
//* クラス日本語名  ：IdTokenAudience の単体テスト（aud の照合）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規作成（#526）
//**********************************************************************************

using Newtonsoft.Json.Linq;

using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `IdTokenAudience`（呼ぶのは、動的登録の `software_statement` と、ID 連携の上流の ID トークン）。
    /// </summary>
    /// <remarks>
    /// **ID 連携の経路は E2E で測れない**（上流の MPAS は `aud` を文字列で出す）ので、ここで両方の呼び手の分を測る。
    /// </remarks>
    public class IdTokenAudienceTests
    {
        /// <summary>期待する宛先</summary>
        private const string Expected = "https://op.example.com";

        /// <summary>文字列か、文字列の配列に期待値が在れば一致する</summary>
        /// <param name="payload">ペイロード（JSON）</param>
        [Theory]
        [Basis("RFC 7519 §4.1.3 / OIDC Core 1.0 §2（設計：IdTokenAudience.Matches の remarks）")]
        [InlineData("{\"aud\":\"https://op.example.com\"}")]
        [InlineData("{\"aud\":[\"https://rp.example.com\",\"https://op.example.com\"]}")]
        public void 文字列か文字列の配列に在れば一致する(string payload)
        {
            Assert.True(IdTokenAudience.Matches(JObject.Parse(payload), Expected));
        }

        /// <summary>配列の中の文字列でない要素は飛ばし、ほかの要素で一致させる</summary>
        /// <param name="payload">ペイロード（JSON）</param>
        [Theory]
        [Basis("#526（設計：IdTokenAudience.Matches の remarks）")]
        [InlineData("{\"aud\":[{\"a\":1},\"https://op.example.com\"]}")]
        [InlineData("{\"aud\":[1,null,true,[\"https://op.example.com\"],\"https://op.example.com\"]}")]
        public void 配列の中の文字列でない要素は飛ばす(string payload)
        {
            Assert.True(IdTokenAudience.Matches(JObject.Parse(payload), Expected));
        }

        /// <summary>文字列でない aud・期待値が無い aud は、例外にせず一致しない</summary>
        /// <param name="payload">ペイロード（JSON）</param>
        [Theory]
        [Basis("RFC 7519 §4.1.3 / #526（設計：IdTokenAudience.Matches の remarks）")]
        [InlineData("{\"aud\":{\"a\":1}}")]
        [InlineData("{\"aud\":{\"aud\":\"https://op.example.com\"}}")]
        [InlineData("{\"aud\":1}")]
        [InlineData("{\"aud\":true}")]
        [InlineData("{\"aud\":null}")]
        [InlineData("{\"aud\":[{\"a\":1},2,null]}")]
        [InlineData("{\"aud\":[[\"https://op.example.com\"]]}")]
        [InlineData("{\"aud\":[]}")]
        [InlineData("{\"aud\":\"https://rp.example.com\"}")]
        [InlineData("{}")]
        public void 文字列でないか期待値が無ければ一致しない(string payload)
        {
            Assert.False(IdTokenAudience.Matches(JObject.Parse(payload), Expected));
        }

        /// <summary>ペイロードか期待値が無ければ一致しない</summary>
        [Fact]
        [Basis("設計：IdTokenAudience.Matches の remarks")]
        public void ペイロードか期待値が無ければ一致しない()
        {
            Assert.False(IdTokenAudience.Matches(null, Expected));
            Assert.False(IdTokenAudience.Matches(JObject.Parse("{\"aud\":\"x\"}"), null));
            Assert.False(IdTokenAudience.Matches(JObject.Parse("{\"aud\":\"\"}"), ""));
        }
    }
}
