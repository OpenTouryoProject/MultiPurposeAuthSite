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
//* クラス名        ：IdFederationOtherUpstreamTests
//* クラス日本語名  ：RT-639.4・.5 ID 連携だけでサインインさせるドメインの利用者を、ほかの上流からの ID 連携で断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（#639）
//**********************************************************************************

using System;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;
using MultiPurposeAuthSite.Tests.E2E.Tests.Issues;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Container
{
    /// <summary>
    /// RT-639.4・.5 **上流の行の `email_domains` に入るドメインの利用者は、そのドメインを書いた上流の行からの ID 連携でだけサインインでき、ほかの上流の行からは断る**（#639）。
    /// </summary>
    /// <remarks>
    /// **上流の側の認証（2FA・無効化）を、同じメアドを名乗れるほかの上流で越えさせない。**
    ///
    /// **下流のコンテナ（net10.0 版）で測る**（上流の行を複数持てるのは、このコンテナだけ。RT-633 と同じ）。
    ///
    /// | 上流の行（compose） | 相手 | 印 |
    /// |---|---|---|
    /// | `upstream2` / `upstream2_saml2` | 上流 2（44304） | 無し |
    /// | **`upstream2_synced` / `upstream2_synced_saml2`** | **同じ上流 2** | `create_users=false`・**`email_domains=e2e639.example`** |
    ///
    /// | 段 | 渡すもの | 期待 |
    /// |---|---|---|
    /// | (1) | 下流に居ないそのドメインの利用者を、ドメインを書いていない行で | サインインせず（作らず）、理由の画面（`SignInOnlyByIdFederation`） |
    /// | (2) | 下流の管理画面で同じメアドの利用者を事前に作り、ドメインを書いた行で | サインインする（メアドで結び付く） |
    /// | (3) | 結び付いた後に、ドメインを書いていない行で | サインインせず、理由の画面 |
    /// | (4) | もう一度、ドメインを書いた行で | サインインする |
    /// </remarks>
    public class IdFederationOtherUpstreamTests : TargetTestBase
    {
        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdFederationOtherUpstreamTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-639.4 そのドメインの利用者は、ほかの上流の行からの ID 連携（OIDC）で断る</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT639_4_ID連携だけのドメインの利用者をほかの上流からのOIDCで断る()
        {
            await this.RunAsync("RT-639.4", "OIDC", "upstream2", "upstream2_synced");
        }

        /// <summary>RT-639.5 そのドメインの利用者は、ほかの上流の行からの ID 連携（SAML2）で断る</summary>
        /// <returns>Task</returns>
        [SkippableFact]
        public async Task RT639_5_ID連携だけのドメインの利用者をほかの上流からのSAML2で断る()
        {
            await this.RunAsync("RT-639.5", "SAML2", "upstream2_saml2", "upstream2_synced_saml2");
        }

        /// <summary>(1)〜(4) を回す</summary>
        /// <param name="id">テストの ID</param>
        /// <param name="protocol">OIDC / SAML2</param>
        /// <param name="otherKey">ドメインを書いていない行の鍵</param>
        /// <param name="domainKey">ドメインを書いた行の鍵</param>
        /// <returns>Task</returns>
        private async Task RunAsync(string id, string protocol, string otherKey, string domainKey)
        {
            using (IdPClient probe = ContainerTargets.Client(ContainerTargets.DownstreamKey))
            {
                string upstream2 = IdFederationProvisioningTests.SkipIfNotConfigured(probe, domainKey);

                Skip.IfNot(probe.Config.Get("IdFederationUpstreams__" + domainKey + "__email_domains") == IdFederationOnlyDomainTests.Domain,
                    "下流コンテナの " + domainKey + " の行に email_domains=" + IdFederationOnlyDomainTests.Domain + " がありません（compose。#639）。");

                TestReport r = this.Report(id,
                    "ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流の行からの ID 連携（" + protocol + "）でだけサインインでき、ほかの上流の行からは断る",
                    "**上流の側の認証（2FA・無効化）を、同じメアドを名乗れるほかの上流で越えさせない**（#639）。"
                    + "**初めての利用者を作る経路と、事前に登録した利用者に結び付く経路・結び付いた後の経路の、どれでも断る。**"
                    + "**2 つの行は、相手・鍵・client_id が同じで、印だけが違う。**",
                    "設計：AccountLink.MaySignInByIdFederation の remarks / #639");

                r.Target(probe.Target.DisplayName + " ← 上流 2（" + upstream2 + "）の " + domainKey + "（email_domains）/ " + otherKey);

                string suffix = Guid.NewGuid().ToString("N").Substring(0, 8);
                string upstreamUser = "e2e639a" + suffix;
                string provisioned = "e2e639p" + suffix;
                string email = upstreamUser + "@" + IdFederationOnlyDomainTests.Domain;

                try
                {
                    r.Step("(0) 上流 2 の管理画面で、そのドメインの上流の利用者を作る（下流には居ない）");

                    await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.Upstream2Key, upstreamUser, email);

                    r.Step("(1) ドメインを書いていない行（" + otherKey + "）で連携する（下流に居ないので、作るところで断る）");

                    IdFederationProvisioningTests.Outcome created = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, upstreamUser, otherKey);

                    r.Verify("500 にしない", created.StatusCode != 500, "500 でない", "HTTP " + created.StatusCode);
                    r.Verify("下流にサインインしない（作らない）", !created.SignedIn,
                        "サインインしない", created.SignedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("ID 連携だけでサインインさせる理由の画面を出す", IdFederationOnlyDomainTests.ShowsReason(created.Body),
                        "SignInOnlyByIdFederation の文面", IdFederationOnlyDomainTests.ShowsReason(created.Body) ? "出た" : "**出ない**");

                    r.Step("(2) 下流の管理画面で同じメアドの利用者を事前に作り、ドメインを書いた行（" + domainKey + "）で連携する");

                    await IdFederationProvisioningTests.CreateUserAsync(ContainerTargets.DownstreamKey, provisioned, email);

                    IdFederationProvisioningTests.Outcome linked = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, upstreamUser, domainKey);

                    r.Verify("ドメインを書いた行からは、サインインする", linked.SignedIn,
                        "サインインする", linked.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + linked.StatusCode + "）");
                    r.VerifyEqual("サインインしたのは、事前に作った利用者（メアドで結び付いた）", email, linked.SignedInEmail);

                    r.Step("(3) 結び付いた後に、ドメインを書いていない行（" + otherKey + "）で連携する");

                    IdFederationProvisioningTests.Outcome other = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, upstreamUser, otherKey);

                    r.Verify("ドメインを書いていない行からは、サインインしない", !other.SignedIn,
                        "サインインしない", other.SignedIn ? "**サインインした**" : "サインインしない");
                    r.Verify("ID 連携だけでサインインさせる理由の画面を出す", IdFederationOnlyDomainTests.ShowsReason(other.Body),
                        "SignInOnlyByIdFederation の文面", IdFederationOnlyDomainTests.ShowsReason(other.Body) ? "出た" : "**出ない**");

                    r.Step("(4) もう一度、ドメインを書いた行（" + domainKey + "）で連携する");

                    IdFederationProvisioningTests.Outcome again = await IdFederationProvisioningTests.FederateAsync(protocol, upstream2, upstreamUser, domainKey);

                    r.Verify("ドメインを書いた行からは、続けてサインインできる", again.SignedIn,
                        "サインインする", again.SignedIn ? "サインインした" : "**サインインしない**（HTTP " + again.StatusCode + "）");
                }
                finally
                {
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.Upstream2Key, upstreamUser);
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.DownstreamKey, provisioned);
                    await IdFederationProvisioningTests.DeleteUserAsync(ContainerTargets.DownstreamKey, upstreamUser);
                }

                r.Done();
            }
        }
    }
}
