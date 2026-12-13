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
//* クラス名        ：FederationMetadataXmlTests
//* クラス日本語名  ：RT-484.8 ID 連携の上流のメタデータを読む口が、DTD を使う攻撃を含むメタデータを使わず、外へ取りに行かない
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（#484）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-484.8. **ID 連携（SAML2）の上流のメタデータを読む口**（`IdFederationSaml2Metadata` → Open棟梁 の `SAML2Metadata`）は、
    /// **DTD を使う攻撃（XXE・外部の DTD・パラメタ実体・XML 爆弾）を含むメタデータを使わず、実体の URL を取りに行かない**（#484）。
    /// </summary>
    /// <remarks>
    /// **IdP の役には、SP のメタデータを読む口が無い**（#534）ので、#484 では、**この配備が XML のメタデータを読む唯一の口**に当てる（#484 の決め）。
    ///
    /// - **メタデータは、テスト自身が配る**（`LocalHttpProbe`。テスト対象のサイトは同じ機械で動くので、`127.0.0.1` に届く）
    /// - **上流の登録は、管理画面で足す**（`/IdFederationAdmin`。user store の行。終わったら消す）
    /// - **メタデータを使ったかは、連携を始めたときの送り先で分かる**：メタデータの SSO の口（`https://md-sso.e2e484.example/sso`）か、登録の倒れ先（`sso_endpoint`。`https://fallback-sso.e2e484.example/sso`）か。
    ///   **どちらの宛先にも、実際には行かない**（送り先の URL を見るだけ）
    /// - **メタデータは URL ごとに 1 時間キャッシュされる**（`SAML2Metadata.CacheLifetime`）ので、型ごと・実行ごとに URL を変える
    /// - **対照（DTD の無いメタデータ）は、メタデータの SSO の口へ送る**。これで、テスト対象が配った URL に取りに来ること（数える仕組みが働くこと）も分かる
    /// </remarks>
    public class FederationMetadataXmlTests : TargetTestBase
    {
        /// <summary>上流の entityID（登録の issuer と、配るメタデータの entityID）</summary>
        private const string UpstreamEntityId = "urn:e2e:484:upstream";

        /// <summary>メタデータが広告する SSO の口</summary>
        private const string MetadataSso = "https://md-sso.e2e484.example/sso";

        /// <summary>登録の倒れ先の SSO の口</summary>
        private const string FallbackSso = "https://fallback-sso.e2e484.example/sso";

        /// <summary>足す上流の鍵の接頭辞</summary>
        private const string KeyPrefix = "e2e_rt484_md";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public FederationMetadataXmlTests(ITestOutputHelper output) : base(output)
        {
        }

        /// <summary>RT-484.8 上流のメタデータに DTD を使う攻撃を含むと、メタデータを使わず、外へ取りに行かない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48408_上流のメタデータのDTDを使う攻撃でメタデータを使わず外へ取りに行かない(string targetKey)
        {
            using (IdPClient admin = this.Client(targetKey))
            using (IdPClient client = this.Client(targetKey))
            using (LocalHttpProbe probe = new LocalHttpProbe())
            {
                await admin.SignInAsAdministratorAsync();

                string index = await IdFederationAdmin.SkipIfLockedDownAsync(admin);

                TestReport r = this.Report("RT-484.8",
                    "ID 連携（SAML2）の上流のメタデータが XXE・外部の DTD・パラメタ実体・XML 爆弾を含むと、そのメタデータを使わず（登録の倒れ先へ送り）、実体の URL を取りに行かない",
                    "**メタデータは外から取りに行く XML**なので、DTD を処理すると XXE・XML 爆弾が当たる。"
                    + "**Open棟梁 の `SAML2Metadata.Parse` は DTD を処理せずに読み、DTD を含むメタデータを読めないものとして扱う**（OpenTouryo#770 と同じ読み方）。"
                    + "**読めなければ、登録の倒れ先（`sso_endpoint`）を使う**（`IdFederationSaml2Metadata.GetSsoUrlAsync`）。"
                    + "**IdP の役には SP のメタデータを読む口が無い（#534）ので、この口に当てる。**",
                    "OpenTouryo#770 / #291 / #484");

                string run = Guid.NewGuid().ToString("N").Substring(0, 8);
                List<string> keys = new List<string>();

                r.Target(client.Target.DisplayName + "（管理画面で足した上流の行。メタデータはテストが配る http://127.0.0.1:<空いたポート>/md/…）");

                try
                {
                    r.Step("(1) 対照：DTD の無いメタデータを配る上流は、メタデータの SSO の口へ送る");

                    string control = await FederationMetadataXmlTests.StartWithMetadataAsync(
                        admin, client, index, keys, probe, "0", run, FederationMetadataXmlTests.Metadata());

                    r.VerifyEqual("(1) 送り先（メタデータの SSO の口）", FederationMetadataXmlTests.MetadataSso, control);
                    r.Verify("(1) テスト対象が、配ったメタデータを取りに来た", probe.HitsUnder("/md/") > 0,
                        "1 回以上", probe.HitsUnder("/md/") + " 回");

                    int i = 0;

                    foreach (Tuple<string, Func<string, string, string>> attack in XmlDtdAttacks.All)
                    {
                        i++;
                        string step = "(" + (i + 1) + ") " + attack.Item1;

                        r.Step(step + "を含むメタデータを配る上流は、登録の倒れ先へ送る");

                        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                        string sent = await FederationMetadataXmlTests.StartWithMetadataAsync(
                            admin, client, index, keys, probe, i.ToString(), run,
                            attack.Item2(FederationMetadataXmlTests.Metadata(), probe.Url("/xxe/" + run + "/" + i)));
                        sw.Stop();

                        r.VerifyEqual(step + " 送り先（登録の倒れ先）", FederationMetadataXmlTests.FallbackSso, sent);
                        r.Verify(step + " 30 秒以内に終わる（展開しない）", sw.Elapsed.TotalSeconds < 30,
                            "30 秒未満", ((int)sw.Elapsed.TotalSeconds < 30) ? "30 秒未満" : "**" + (int)sw.Elapsed.TotalSeconds + " 秒**");
                    }

                    r.Step("(" + (XmlDtdAttacks.All.Count + 2) + ") 実体・DTD の URL に、テスト対象が取りに来ていない");

                    int hits = probe.HitsUnder("/xxe/");

                    r.Verify("実体・DTD の URL に来た数", hits == 0, "0", hits.ToString());
                }
                finally
                {
                    foreach (string key in keys)
                    {
                        await IdFederationAdmin.DeleteAsync(admin, key);
                    }
                }

                r.Done();
            }
        }

        /// <summary>メタデータを配り、それを指す上流の行を足し、その上流で連携を始めて、送り先（クエリの前まで）を返す</summary>
        /// <param name="admin">管理者のクライアント</param>
        /// <param name="client">連携を始めるクライアント（サインインしていない）</param>
        /// <param name="index">管理画面の一覧の本文（前の実行の残りを消すため）</param>
        /// <param name="keys">足した鍵（後で消す）</param>
        /// <param name="probe">LocalHttpProbe</param>
        /// <param name="suffix">鍵と URL の末尾</param>
        /// <param name="run">実行ごとの値（URL のキャッシュを避ける）</param>
        /// <param name="metadata">配るメタデータ</param>
        /// <returns>送り先（スキーム・ホスト・パス）。リダイレクトしなければ「（リダイレクトしない）」</returns>
        private static async Task<string> StartWithMetadataAsync(
            IdPClient admin, IdPClient client, string index, List<string> keys,
            LocalHttpProbe probe, string suffix, string run, string metadata)
        {
            string key = FederationMetadataXmlTests.KeyPrefix + suffix;

            if (IdFederationAdmin.Contains(index, key))
            {
                await IdFederationAdmin.DeleteAsync(admin, key);
            }

            string url = probe.Serve("/md/" + run + "/" + suffix + ".xml", "application/samlmetadata+xml", metadata);

            HttpResponseMessage create = await IdFederationAdmin.CreateAsync(
                admin, key, "saml2", "E2E RT-484 metadata " + suffix, FederationMetadataXmlTests.UpstreamEntityId,
                new Dictionary<string, string>()
                {
                    { "MetadataUrl", url },
                    { "SsoEndpoint", FederationMetadataXmlTests.FallbackSso }
                });

            //  **確かめる前に控える**（足せていて Assert で抜けても、finally で消す）。
            keys.Add(key);

            Assert.True(
                create.StatusCode == HttpStatusCode.Found || create.StatusCode == HttpStatusCode.Redirect || create.StatusCode == HttpStatusCode.SeeOther,
                "前提: 上流の行を足せること（HTTP " + (int)create.StatusCode + "）");

            Saml2FederationResult start = await Saml2Federation.StartAsync(client, key);

            if (string.IsNullOrEmpty(start.SsoUrl))
            {
                return "（リダイレクトしない）";
            }

            Uri sso;

            return Uri.TryCreate(start.SsoUrl, UriKind.Absolute, out sso) ? sso.GetLeftPart(UriPartial.Path) : start.SsoUrl;
        }

        /// <summary>上流の IdP のメタデータ（SSO の口だけ。鍵は広告しない）</summary>
        /// <returns>XML</returns>
        private static string Metadata()
        {
            return "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"" + FederationMetadataXmlTests.UpstreamEntityId + "\">"
                + "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
                + "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"" + FederationMetadataXmlTests.MetadataSso + "\"/>"
                + "</md:IDPSSODescriptor>"
                + "</md:EntityDescriptor>";
        }
    }
}
