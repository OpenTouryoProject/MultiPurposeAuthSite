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
//* クラス名        ：SubjectSectorReservedTests
//* クラス日本語名  ：RT-646 SAML2 の persistent の NameID の Sector の接頭辞（saml:）で始まる client_id を作らない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規（#646）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Issues
{
    /// <summary>
    /// RT-646 **pairwise の sub と SAML2 の persistent の NameID を、表（Sector × 利用者）に記録して引く**（#646）。
    /// </summary>
    /// <remarks>
    /// **#646 から、pairwise の sub と persistent の NameID は、戻せない HMAC で作り、表に記録してから出す**（作り方の単体テストは `PairwiseSubjectTests`）。
    /// **SAML2 の Sector は `saml:` ＋ Issuer のハッシュ**で、OIDC の Sector（`client_id`・`host:` ＋ ホスト名）と名前を分ける。
    /// **分けた名前は、その形の `client_id` を作れると重なる**ので、管理画面は作らない（`host:` は `RT-364.4` の (5)）。
    /// </remarks>
    public class SubjectSectorReservedTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SubjectSectorReservedTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-646.1

        /// <summary>RT-646.1 管理画面で、「saml:」で始まる client_id の登録は作られない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT64601_管理画面でsamlで始まるclient_idの登録は作られない(string targetKey)
        {
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-646.1",
                    "管理画面で、`saml:` で始まる `client_id` の登録は作られない（同じ形で、接頭辞の無い `client_id` は作られる）",
                    "**SAML2 の persistent の NameID の Sector は `saml:` ＋ Issuer のハッシュ**で、**OIDC の Sector（`client_id`）と同じ表に入る**。"
                    + "**その形の `client_id` を作れると、SAML2 の Sector と同じ名前になり、同じ表の行（同じ値）を引ける**ので、"
                    + "**`host:` と同じく、管理画面は作らない**（使えない `client_id` として、同じ文言で断る）。"
                    + "**作られないことが、画面の別の確かめで断られたせいでないこと**を、同じ形で接頭辞の無い `client_id` が作られることで確かめる。",
                    "設計：Const.SectorSamlPrefix の remarks / #646");

                r.Target("POST /Manage/AddSaml2OAuth2Data（ClientID = saml:…）→ GET /Manage/Saml2OAuth2DataList");

                await client.SignInAsync();

                string suffix = "e2e646" + Guid.NewGuid().ToString("N").Substring(0, 8);
                string reserved = "saml:" + suffix;

                try
                {
                    r.Step("(1) client_id を「saml:」＋ 値にして、登録を作ろうとする");

                    await ManageClientRegistration.RegisterWithSecretAsync(client,
                        new Dictionary<string, string>() { { "ClientID", reserved } });

                    r.Step("(2) 同じ形で、接頭辞の無い client_id の登録を作る（比べるため）");

                    await ManageClientRegistration.RegisterWithSecretAsync(client,
                        new Dictionary<string, string>() { { "ClientID", suffix } });

                    List<string> listed = await ManageClientRegistration.ListAsync(client);

                    r.Verify("**「saml:」で始まる client_id の登録は作られない**",
                        !listed.Contains(reserved),
                        "作られない", listed.Contains(reserved) ? "**作られた**" : "作られない");

                    r.Verify("接頭辞の無い client_id の登録は、同じ形で作られる（画面の別の確かめで断られていない）",
                        listed.Contains(suffix),
                        "作られる", listed.Contains(suffix) ? "作られる" : "**作られない**（比べられない）");
                }
                finally
                {
                    await ManageClientRegistration.RemoveOneAsync(client, reserved);
                    await ManageClientRegistration.RemoveOneAsync(client, suffix);
                }

                r.Done();
            }
        }

        #endregion
    }
}
