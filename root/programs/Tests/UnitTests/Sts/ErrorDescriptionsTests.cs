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
//* クラス名        ：ErrorDescriptionsTests
//* クラス日本語名  ：ErrorDescriptions の単体テスト（地域化しない文面と、画面での引き直し）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/06  玄人 幸道         新規作成（#474）
//**********************************************************************************

using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Resources;
using System.Threading;

using MultiPurposeAuthSite.TokenProviders;

using Xunit;

using AppResources = MultiPurposeAuthSite.Resources.ApplicationOAuthBearerTokenProvider;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `ErrorDescriptions`（E2E は ROPC の誤ったパスワードと、登録の無い client_id のエラー画面を測る。
    /// ここでは、**リソースのすべての文面**を測る）
    /// </summary>
    public class ErrorDescriptionsTests
    {
        /// <summary>既定の（地域化しない）リソースの文字列（図・アイコンの雛形の項目は除く）</summary>
        private static List<KeyValuePair<string, string>> InvariantTexts()
        {
            ResourceSet set = AppResources.ResourceManager.GetResourceSet(CultureInfo.InvariantCulture, true, false);

            return set.Cast<DictionaryEntry>()
                .Where(e => e.Value is string && (string)e.Key != "Name1")
                .Select(e => new KeyValuePair<string, string>((string)e.Key, (string)e.Value))
                .ToList();
        }

        /// <summary>RFC 6749 §5.2 の error_description に使える文字（%x20-21 / %x23-5B / %x5D-7E）</summary>
        private static bool IsErrorChar(char c)
        {
            return (c >= 0x20 && c <= 0x21) || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E);
        }

        /// <summary>地域化しない文面は、どれも RFC 6749 §5.2 の文字だけ（要求の言語によらない）</summary>
        [Fact]
        [Basis("RFC 6749 §5.2 / #474")]
        public void 地域化しない文面はRFC6749の文字だけ()
        {
            CultureInfo saved = Thread.CurrentThread.CurrentUICulture;

            try
            {
                Thread.CurrentThread.CurrentUICulture = new CultureInfo("ja-JP");

                List<KeyValuePair<string, string>> texts = ErrorDescriptionsTests.InvariantTexts();

                Assert.NotEmpty(texts);

                foreach (KeyValuePair<string, string> t in texts)
                {
                    string text = ErrorDescriptions.Of(t.Key);

                    Assert.False(string.IsNullOrEmpty(text), t.Key);
                    Assert.True(text.All(ErrorDescriptionsTests.IsErrorChar), t.Key + " : " + text);
                }
            }
            finally
            {
                Thread.CurrentThread.CurrentUICulture = saved;
            }
        }

        /// <summary>地域化しない文面は重ならない（画面で引き直すときに、取り違えない）</summary>
        [Fact]
        [Basis("#474（設計：ErrorDescriptions.ForScreen の remarks）")]
        public void 地域化しない文面は重ならない()
        {
            List<string> values = ErrorDescriptionsTests.InvariantTexts().Select(t => t.Value).ToList();

            Assert.Equal(values.Count, values.Distinct().Count());
        }

        /// <summary>画面では、要求の言語（ja-JP）の文面に引き直す。リソースに無い文面は、そのまま返す</summary>
        /// <param name="input">error_description</param>
        /// <param name="expected">画面に出す文面</param>
        [Theory]
        [Basis("#474（設計：ErrorDescriptions.ForScreen の remarks）")]
        [InlineData("Invalid client_id.", "無効なclient_idです。")]
        [InlineData("The id_token_hint is not an ID Token issued by this server.", "The id_token_hint is not an ID Token issued by this server.")]
        [InlineData("", "")]
        [InlineData(null, null)]
        public void 画面では要求の言語の文面に引き直す(string input, string expected)
        {
            CultureInfo saved = Thread.CurrentThread.CurrentUICulture;

            try
            {
                Thread.CurrentThread.CurrentUICulture = new CultureInfo("ja-JP");

                Assert.Equal(expected, ErrorDescriptions.ForScreen(input));
            }
            finally
            {
                Thread.CurrentThread.CurrentUICulture = saved;
            }
        }
    }
}
