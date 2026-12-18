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
//* クラス名        ：ThirdPartyResourceTests
//* クラス日本語名  ：RT-548 サインインの画面に、第三者のオリジンのスクリプト・スタイルを置かない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（#548）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-548. **サインインの画面に、第三者のオリジンのスクリプト・スタイルを置かない**（#548）。
    /// </summary>
    /// <remarks>
    /// **以前は、両版のサインインの画面と net10.0 版の WebAuthn の登録の画面が、
    /// 第三者の CDN から SweetAlert（版を固定しない）・popper.js・その CSS を、SRI なしで読んでいた。**
    /// **CDN かパッケージが乗っ取られると、パスワードを入れる画面で、第三者のスクリプトがサイトのオリジンで動く。**
    /// **依存を外した**（net48 版は使っていなかった。net10.0 版のダイアログは、画面の中の表示にした）。
    ///
    /// **置き換えた表示がブラウザで動くことは `RT-548.2`**（`Tests/WebUI/WebAuthnProgressTests`）。
    /// </remarks>
    public class ThirdPartyResourceTests : TargetTestBase
    {
        /// <summary>`script` の `src`・`link` の `href`</summary>
        private static readonly Regex ResourceRegex = new Regex(
            "<(?<tag>script|link)\\b[^>]*?\\b(?:src|href)\\s*=\\s*[\"'](?<url>[^\"']+)[\"']",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ThirdPartyResourceTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-548.1 サインインの画面と WebAuthn の登録の画面は、第三者のオリジンの資源を読まない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT54801_サインインの画面は第三者のオリジンの資源を読まない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (IdPClient anonymous = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-548.1",
                    "サインインの画面と WebAuthn の登録の画面は、第三者のオリジンのスクリプト・スタイルを読まない",
                    "**以前は、第三者の CDN から SweetAlert（版を固定しない）・popper.js・その CSS を、SRI なしで読んでいた**（#548）。"
                    + "**認可の要求を持つ画面（サインインの画面）は、第三者の資源を含まないべき**（RFC 9700 §4.2.4）。"
                    + "**パスワードを入れる画面で、第三者のスクリプトがサイトのオリジンで動かないようにする。**",
                    "RFC 9700 §4.2.4 / #548");

                Uri origin = new Uri(client.Target.BaseUrl);

                r.Target(client.Target.DisplayName + "（" + origin.GetLeftPart(UriPartial.Authority) + "）");

                r.Step("(1) サインインの画面（未サインイン）の `script`・`link` を見る");

                HttpResponseMessage login = await anonymous.GetAsync("/Account/Login");
                string loginHtml = await login.Content.ReadAsStringAsync();

                Assert.True(login.IsSuccessStatusCode, "前提: サインインの画面が開くこと（HTTP " + (int)login.StatusCode + "）");

                List<string> loginThirdParty = ThirdPartyResourceTests.ThirdPartyResources(loginHtml, origin);

                r.Verify("サインインの画面は、第三者のオリジンの資源を読まない", loginThirdParty.Count == 0,
                    "無い", (loginThirdParty.Count == 0) ? "無かった" : "**" + string.Join(" / ", loginThirdParty) + "**");

                if (targetKey != TestEnv.CoreKey)
                {
                    r.Note("**net48 版には WebAuthn の登録の画面が無い**（#137）ので、(2) は net10.0 版だけで測る。");
                    r.Done();
                    return;
                }

                r.Step("(2) WebAuthn の登録の画面（サインイン済み）の `script`・`link` を見る");

                HttpResponseMessage add = await client.GetAsync("/Manage/AddWebAuthnData");
                string addHtml = await add.Content.ReadAsStringAsync();

                Assert.True(add.IsSuccessStatusCode, "前提: WebAuthn の登録の画面が開くこと（HTTP " + (int)add.StatusCode + "）");

                List<string> addThirdParty = ThirdPartyResourceTests.ThirdPartyResources(addHtml, origin);

                r.Verify("WebAuthn の登録の画面は、第三者のオリジンの資源を読まない", addThirdParty.Count == 0,
                    "無い", (addThirdParty.Count == 0) ? "無かった" : "**" + string.Join(" / ", addThirdParty) + "**");

                r.Done();
            }
        }

        /// <summary>画面の `script`・`link` のうち、ほかのオリジンを指すもの</summary>
        /// <param name="html">画面</param>
        /// <param name="origin">対象のオリジン</param>
        /// <returns>ほかのオリジンを指す URL</returns>
        /// <remarks>**相対の URL は同じオリジン。** `//host` で始まる URL は、スキームを補って比べる。</remarks>
        public static List<string> ThirdPartyResources(string html, Uri origin)
        {
            List<string> ret = new List<string>();

            foreach (Match m in ThirdPartyResourceTests.ResourceRegex.Matches(html ?? ""))
            {
                string url = m.Groups["url"].Value.Trim();
                string absolute = url.StartsWith("//") ? origin.Scheme + ":" + url : url;

                if (!absolute.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                    && !absolute.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                Uri uri;

                if (!Uri.TryCreate(absolute, UriKind.Absolute, out uri)
                    || !string.Equals(uri.GetLeftPart(UriPartial.Authority),
                        origin.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
                {
                    ret.Add(m.Groups["tag"].Value.ToLowerInvariant() + " " + url);
                }
            }

            return ret;
        }
    }
}
