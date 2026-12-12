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
//* クラス名        ：ConsentLongScopeTests
//* クラス日本語名  ：長い scope の認可要求への同意の回帰テスト（#524）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/11  玄人 幸道         新規（#524）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-524. **長い scope の認可要求に同意しても、500 にしない**（#524）。
    /// </summary>
    /// <remarks>
    /// **同意の判定と記録は、発行する scope（scopes_supported と登録で絞った後）だけで行う。**
    /// 以前は要求の scope をそのまま記録していたので、知らない scope を並べた要求では、
    /// 記録の列（`ConsentGrant.Scopes`。3 方言とも 1024 文字）を超え、DB のストアで同意したところで 500 になっていた。
    /// **知らない scope は、記録に入らず、足しても同意を取り直さない。**
    /// </remarks>
    public class ConsentLongScopeTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public ConsentLongScopeTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-524.1 長い scope の認可要求に同意すると、コードが返り、知らない scope は記録されない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT52401_長いscopeに同意してもコードが返り知らないscopeは記録しない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-524.1",
                    "/authorize : openid に知らない scope を並べて 1024 文字・1025 文字にした scope で、同意の画面（prompt=consent）で同意すると、500 にも例外のエラー画面にもならず認可コードが返る。同意の記録（/Manage/ConsentGrants）に知らない scope は入らない。知らない scope を足した prompt=none の要求は、同意を取り直さずに認可コードが返る",
                    "**同意の判定と記録は、発行する scope だけで行う**（知らない scope は発行しないので、同意を求める対象でも、記録する対象でもない）。"
                    + "**以前は要求の scope をそのまま記録し、記録の列（`ConsentGrant.Scopes` の 1024 文字）を超えて、DB のストアで 500 になっていた。**"
                    + "**記録は前に同意した scope と合わせるので、要求が 1024 文字でも超えていた。**",
                    "#524 / RFC 6749 §3.3");

                ClientRegistration reg = Flows.Registration(client, KnownClients.MvcSample);

                //  **実行ごとに違う印**（DB のストアは実行をまたいで記録が残るので、前の実行の値と取り違えない）。
                string marker = "e2e524" + Guid.NewGuid().ToString("N").Substring(0, 8);

                r.Target("client_name=" + KnownClients.MvcSample + "（response_type=code。サインイン済み）/ 知らない scope の印=" + marker);

                int step = 1;

                foreach (int length in new int[] { 1024, 1025 })
                {
                    r.Step("(" + step++ + ") scope が " + length + " 文字（openid ＋ 知らない scope）で、同意の画面で同意する");

                    string scope = ConsentLongScopeTests.LongScope(marker, length);

                    r.VerifyEqual("scope の長さ（送る前の確かめ）", length.ToString(), scope.Length.ToString());

                    AuthZResponse authz = await client.AuthorizeAsync(
                        ConsentLongScopeTests.Parameters(reg, scope, "consent", "e2e-state-524-" + length));

                    r.Verify("同意の画面が出る（prompt=consent）", authz.NeedsConsent,
                        "同意の画面", authz.NeedsConsent ? "出た" : "**出ない**（" + authz.ToString() + "）");

                    if (!authz.NeedsConsent)
                    {
                        continue;
                    }

                    AuthZResponse granted = await client.GrantConsentAsync(authz);

                    bool toErrorScreen = !string.IsNullOrEmpty(granted.Location)
                        && granted.Location.IndexOf("/Error/Index", StringComparison.OrdinalIgnoreCase) >= 0;

                    r.Verify("同意しても 500 にも例外のエラー画面にもならない",
                        (int)granted.StatusCode < 500 && !toErrorScreen,
                        "500 でも /Error/Index でもない",
                        (int)granted.StatusCode + (toErrorScreen ? "（/Error/Index）" : ""));

                    r.Verify("認可コードが返る", !string.IsNullOrEmpty(granted.Code),
                        "code あり",
                        string.IsNullOrEmpty(granted.Code)
                            ? "**返らなかった**（error=" + (granted.Error ?? "なし") + "）" : "あり（値は伏せる）");
                }

                r.Step("(" + step++ + ") 同意の記録に、知らない scope が入らない");

                HttpResponseMessage page = await client.GetAsync("/Manage/ConsentGrants");
                string list = page.IsSuccessStatusCode ? await page.Content.ReadAsStringAsync() : null;

                r.Verify("同意の一覧に " + KnownClients.MvcSample + " が出る",
                    list != null && list.Contains(KnownClients.MvcSample),
                    "出る",
                    list == null ? "**画面が出ない**（HTTP " + (int)page.StatusCode + "）"
                        : (list.Contains(KnownClients.MvcSample) ? "出た" : "**一覧に無い**"));

                r.Verify("同意の一覧に、知らない scope の印が無い",
                    list != null && !list.Contains(marker),
                    "無い",
                    list == null ? "読めない" : (list.Contains(marker) ? "**在る**" : "無い"));

                r.Step("(" + step++ + ") 知らない scope を足した prompt=none の要求は、同意を取り直さない");

                AuthZResponse none = await client.AuthorizeAsync(
                    ConsentLongScopeTests.Parameters(reg, "openid " + marker + "-none", "none", "e2e-state-524-none"));

                r.Verify("認可コードが返る（consent_required にならない）", !string.IsNullOrEmpty(none.Code),
                    "code あり",
                    string.IsNullOrEmpty(none.Code)
                        ? "**返らなかった**（error=" + (none.Error ?? "なし") + "）" : "あり（値は伏せる）");

                r.Note("**以前は、知らない scope を足すたびに同意の画面を出し直していた**（`prompt=none` なら `consent_required`）。"
                    + "**知らない scope は発行しない**（`scopes_supported` と登録で絞る）ので、取り直す意味が無い。");

                r.Done();
            }
        }

        #region 部品

        /// <summary>openid に知らない scope を並べて、ちょうどの長さにする</summary>
        /// <param name="marker">知らない scope の印</param>
        /// <param name="length">長さ</param>
        /// <returns>scope</returns>
        private static string LongScope(string marker, int length)
        {
            StringBuilder sb = new StringBuilder("openid");

            for (int i = 0; sb.Length < length; i++)
            {
                string token = " " + marker + "-" + i.ToString("D4");
                int rest = length - sb.Length;

                if (token.Length <= rest)
                {
                    sb.Append(token);
                }
                else if (rest >= 2)
                {
                    //  **最後は、残りの長さの知らない scope にする。**
                    sb.Append(" ").Append(new string('z', rest - 1));
                }
                else
                {
                    //  **残りが 1 文字なら、前の scope を 1 文字伸ばす**（空白で終わらせない）。
                    sb.Append("z");
                }
            }

            return sb.ToString();
        }

        /// <summary>認可要求の引数</summary>
        /// <param name="reg">登録</param>
        /// <param name="scope">scope</param>
        /// <param name="prompt">prompt</param>
        /// <param name="state">state</param>
        /// <returns>引数</returns>
        private static Dictionary<string, string> Parameters(
            ClientRegistration reg, string scope, string prompt, string state)
        {
            return new Dictionary<string, string>()
            {
                { "response_type", "code" },
                { "client_id", reg.ClientId },
                { "redirect_uri", reg.RedirectUri },
                { "scope", scope },
                { "state", state },
                { "nonce", "nonce-" + state },
                { "prompt", prompt }
            };
        }

        #endregion
    }
}
