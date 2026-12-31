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
//* クラス名        ：IdpRequestRulesTests
//* クラス日本語名  ：RT-484 SAML2 の IdP の役が、要求の署名・属性・要素を、仕様どおりに扱う（要求の一覧の隙間）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（#484）
//*  2026/12/13  玄人 幸道         要求の Subject を照らすこと（RT-537.1）を足し、RT-484.5 の (3) の観測を外した（#537）
//*  2026/12/13  玄人 幸道         ForceAuthn の再認証（RT-535.1〜.5）を足し、RT-484.5 の (2) の観測を外した（#535）
//*  2026/12/13  玄人 幸道         IsPassive（RT-536.1〜.3）を足し、RT-535.5 をエラーの応答の検証に上げ、RT-484.5 の (4) の観測を外した（#536）
//*  2026/12/13  玄人 幸道         受けられない NameIDPolicy の形式（RT-538.1）を足し、RT-484.5 の (2) の観測を外した（#538）
//*  2026/12/13  玄人 幸道         RT-484.5 を、メタデータの根の要素の有効期間（cacheDuration。OpenTouryo#793 で部品が入れる）の検証に上げた（未修正の不適合が無くなった。#539）
//*  2026/12/13  玄人 幸道         RT-535.5・RT-536.*・RT-537.1・RT-538.1 で、エラーの応答の 2 段目の状態コード（NoPassive・UnknownPrincipal・InvalidNameIDPolicy）を確かめる（OpenTouryo#794。#539）
//*  2026/12/30  玄人 幸道         RT-635.1（展開すると上限を超える Redirect の要求を、署名を確かめる前に読めないものとして断る。OpenTouryo#863）を足した（#635）
//*  2026/12/31  玄人 幸道         RT-636.1（読めない要求は、例外を起こさずにエラー画面にし、指紋の付いた操作ログの行を書く）を足し、RT-635.1 の (2) の断り方を検証に上げた（#636）
//**********************************************************************************

using System;
using System.Linq;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-484. **SAML2 の IdP の役（`/saml2request`）が、要求の署名・属性・要素を、仕様どおりに扱う**（#484 の要求の一覧の隙間）。
    /// </summary>
    /// <remarks>
    /// **偽の要求は、テスト自身が SP の振りをして作る**（`Saml2.BuildAuthnRequest` を書き換え、SP の鍵 `SpRp_RsaPfxFilePath` で署名する）。
    /// **要求の XML の検証そのもの（署名・構造）は Open棟梁 の部品**で、部品の判定は OpenTouryo#756 が測る。**ここでは、MPAS が断るか・何を返すか**を測る。
    ///
    /// | | 測ること | 要求の一覧（`ANALYSIS-IdP.requirement.md` 5.2 節） |
    /// |---|---|---|
    /// | **`RT-484.1`** | 署名の組（Binding × 署名 × SP の鍵）で、確かめられない要求を断る。失敗を HTTP のエラーの状態コードで示さない | REQ-SAML-CORE-3.2.1-2・REQ-SAML-BIND-3.5.5.2-4・REQ-SAML-PROF-4.1.6-1・REQ-SAML-BIND-3.4.6-1 |
    /// | **`RT-484.2`** | `Issuer` の無い要求を断る。`Format` の違う `Issuer`・古い `IssueInstant`・同じ `ID` の送り直しは観測 | REQ-SAML-PROF-4.1.4.1-2 |
    /// | **`RT-484.3`** | Redirect の署名を、受けたままの URL 符号化（小文字の `%2f`）で確かめる | REQ-SAML-BIND-3.4.4.1-1 |
    /// | **`RT-484.4`** | 応答の `Destination`・bearer の `SubjectConfirmationData` の `InResponseTo`・メタデータの `protocolSupportEnumeration` | REQ-SAML-BIND-3.5.5.2-5・REQ-SAML-PROF-4.1.4.2-4・REQ-SAML-META-2.4.1-1 |
    /// | **`RT-484.6`** | XML への攻撃（署名の付け替え：署名した要求を別の要求で包む・Redirect の署名を別の要求に付け替える。`Issuer` へのコメントの挿入） | 既知の攻撃の型（SAML Core 5.4.2） |
    /// | **`RT-484.7`** | XML への攻撃（XXE・外部の DTD・パラメタ実体・XML 爆弾）を Redirect・POST の要求に当て、断ること・外へ取りに行かないことを測る | 既知の攻撃の型（OpenTouryo#770） |
    /// | **`RT-636.1`** | **読めない要求（展開できない Redirect・XML でない POST）は、500 にせず、SP へ応答を返さずにエラー画面にし、受けた値の指紋の付いた操作ログの行（読めない）を書く**（#636。以前は例外の経路でエラー画面にしていた） | 既知の攻撃の型（読めない入力） |
    /// | **`RT-635.1`** | **縮めると小さく、展開すると上限（256 KB）を超える Redirect の要求を、500 にせず断る。上限の内なら同じ要求が通る**（OpenTouryo#863 で部品が上限を持った。#635） | 既知の攻撃の型（GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5） |
    /// | **`RT-484.5`** | **メタデータの根の要素が、有効期間（`validUntil` か `cacheDuration`）を持つ**（OpenTouryo#793 で部品が `cacheDuration` を入れる。#539 で観測から検証に上げた） | REQ-SAML-META-2.3.2-2 |
    /// | **`RT-538.1`** | **受けられない `NameIDPolicy` の形式（知らない形式・`encrypted`・`transient`）には、Requester のエラーの応答で Assertion を入れない。受ける 3 つの形式は、その形式で Success**（#538 で直した。`RT-484.5` の観測から移した） | REQ-SAML-CORE-3.4.1.1-1 |
    /// | **`RT-535.1`〜`.5`** | **`ForceAuthn="true"` の要求は、サインイン済みでも再認証を求め（Redirect・POST・認証 Cookie の付かない POST）、再認証の後に応答する。未サインインで来たなら、1 回のサインインで応答する。`IsPassive="true"` も付いていれば、サインアウトさせずにエラーの応答で断る**（#535 で直した。`RT-484.5` の観測から移した） | REQ-SAML-CORE-3.4.1-1 |
    /// | **`RT-536.1`〜`.3`** | **`IsPassive="true"` の要求は、画面を出さずに認証できない（未サインイン）なら、サインインの画面へ送らず、エラーの応答（Responder）を返す。POST は続きの口で決める。サインイン済みなら今までどおり応答する**（#536 で直した。`RT-484.5` の観測から移した） | REQ-SAML-CORE-3.4.1-2 |
    /// | **`RT-537.1`** | **要求の `Subject` が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない**（#537 で直した。`RT-484.5` の観測から移した） | REQ-SAML-PROF-4.1.4.1-5 |
    ///
    /// - **`RT-484.5` は、#484 で見つけた不適合を観測していた**（`ForceAuthn`・`IsPassive`・`Subject`・`NameIDPolicy`・メタデータの有効期間）。**どれも直して、検証に上げた**（#535〜#538・#539）
    /// - **IdP が出すすべての SAML2 の応答の形**は、共通の規則（`Saml2ResponseShape`）が、どのテストでも見る
    /// </remarks>
    public class IdpRequestRulesTests : TargetTestBase
    {
        /// <summary>エラー画面の文言</summary>
        private const string ErrorScreen = "エラーが発生しました";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public IdpRequestRulesTests(ITestOutputHelper output) : base(output)
        {
        }

        #region RT-484.1

        /// <summary>RT-484.1 署名の組（Binding × 署名 × SP の鍵）で、確かめられない要求を断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48401_署名を確かめられない要求をBindingと鍵の組で断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.1",
                    "SAML2 の IdP の役は、署名を確かめられない要求を、Binding（Redirect・POST）と SP の鍵の有無によらず断る（サインイン済みでも）",
                    "**要求の署名が在れば確かめ、合わなければ中身に頼らない**（SAML Core 3.2.1）。**メタデータで WantAuthnRequestsSigned を広告しているので、署名の無い要求も受けない**（#400）。"
                    + "**署名した HTTP-POST の要求の Destination も、受けた口と照らす**（SAML Bindings §3.5.5.2）。"
                    + "**失敗を HTTP のエラーの状態コードで示さない**（SAML Bindings §3.4.6・§3.5.6）。"
                    + "**#484 の前は、POST の署名の無い要求・サインイン済みの POST の壊れた署名・鍵の無い SP の署名した要求を、測っていなかった。**",
                    "SAML Core 3.2.1 / SAML Bindings §3.5.5.2 / SAML Bindings §3.4.6 / #400 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string keyless = KnownClients.SeededClientId(KnownClients.TestClient_23);

                Assert.False(string.IsNullOrEmpty(keyless), "前提: " + KnownClients.TestClient_23 + " の client_id が分かること（種データ）");

                keyless = "http://" + keyless;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET・POST /saml2request（TestClient は jwk_rsa_publickey を登録している。TestClient_23 は登録していない）");

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    r.Step("(1) 対照：鍵を登録した SP の、署名した POST の要求は、Success");

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(1)",
                        await IdpRequestRulesTests.PostAsync(client, Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyed, endpoint), cert)),
                        Saml2.StatusSuccess);

                    r.Step("(2) 鍵を登録した SP の、署名の無い POST の要求は、Requester");

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(2)",
                        await IdpRequestRulesTests.PostAsync(client, IdpRequestRulesTests.Request(keyed, endpoint)),
                        Saml2.StatusRequester);

                    r.Step("(3) 鍵を登録していない SP の、署名の無い POST の要求は、Requester");

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(3)",
                        await IdpRequestRulesTests.PostAsync(client, IdpRequestRulesTests.Request(keyless, endpoint)),
                        Saml2.StatusRequester);

                    r.Step("(4) 鍵を登録した SP の、署名の後に ACS URL を足した POST の要求は、Requester（サインイン済み）");

                    string tampered = Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyed, endpoint), cert)
                        .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest AssertionConsumerServiceURL=\"https://evil.e2e.example/acs\" ");

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(4)",
                        await IdpRequestRulesTests.PostAsync(client, tampered), Saml2.StatusRequester);

                    r.Step("(5) 鍵を登録していない SP の、署名した要求（Redirect・POST）は、確かめる鍵が無いので Requester");

                    using (RSA rsa = cert.GetRSAPrivateKey())
                    {
                        await IdpRequestRulesTests.VerifyStatusAsync(r, "(5) Redirect",
                            await client.GetAsync("/saml2request?" + Saml2.ToSignedRedirectQuery(IdpRequestRulesTests.Request(keyless, endpoint), rsa)),
                            Saml2.StatusRequester);
                    }

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(5) POST",
                        await IdpRequestRulesTests.PostAsync(client, Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyless, endpoint), cert)),
                        Saml2.StatusRequester);

                    r.Step("(6) 鍵を登録した SP の、Signature の値を壊した Redirect の要求は、Requester（サインイン済み）");

                    string query = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.Request(keyed, endpoint));

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(6)",
                        await client.GetAsync("/saml2request?" + IdpRequestRulesTests.BreakSignature(query)), Saml2.StatusRequester);

                    r.Step("(7) 鍵を登録した SP の、署名した POST の要求で、Destination が受けた口と違えば、捨てる（SP へ応答を返さない）");

                    await IdpRequestRulesTests.VerifyDiscardedAsync(r, "(7)",
                        await IdpRequestRulesTests.PostAsync(client,
                            Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyed, "https://idp.e2e.example/saml2request"), cert)));
                }

                r.Done();
            }
        }

        #endregion

        #region RT-484.2

        /// <summary>RT-484.2 Issuer の無い要求を断る。Issuer の Format・古い IssueInstant・同じ ID の送り直しを観測する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48402_Issuerの無い要求を断りIssuerの形と古さと送り直しを観測する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.2",
                    "SAML2 の IdP の役は、Issuer の無い要求に Assertion を返さない。Issuer の Format・古い IssueInstant・同じ ID の送り直しの扱いを記録する",
                    "**Web Browser SSO の AuthnRequest には、SP の識別子の Issuer が要る**（Format は省くか entity。SAML Profiles §4.1.4.1）。"
                    + "**IssueInstant の古さと、要求の ID の送り直しは、IdP の役の MUST に無い**ので、受けるかを観測する。",
                    "SAML Profiles §4.1.4.1 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SpRp_RsaPfxFilePath の鍵で署名する）");

                r.Step("(1) Issuer の無い要求（署名して送る）は、Assertion を返さない（登録を引けない）");

                string noIssuer = Regex.Replace(IdpRequestRulesTests.Request(keyed, endpoint), "<saml:Issuer>[^<]*</saml:Issuer>", "");
                Outcome o1 = await IdpRequestRulesTests.SendSignedAsync(client, noIssuer);

                r.Verify("(1) 500 にしない", o1.Status != 500, "500 でない", "HTTP " + o1.Status);
                r.Verify("(1) Assertion を返さない", o1.Response == null || !o1.Response.HasAssertion,
                    "返さない", (o1.Response != null && o1.Response.HasAssertion) ? "**返した**" : o1.Describe());

                r.Step("(2) Issuer の Format を emailAddress にした要求（署名して送る）");

                Outcome o2 = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint).Replace("<saml:Issuer>",
                        "<saml:Issuer Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">"));

                r.Observe("(2) Issuer の Format が entity でない要求", o2.Describe(),
                    "SAML Profiles §4.1.4.1 は、Format を省くか entity にすることを SP に求める（IdP が断るかは決めていない）");

                r.Step("(3) IssueInstant が 2000 年の要求（署名して送る）");

                Outcome o3 = await IdpRequestRulesTests.SendSignedAsync(client,
                    Regex.Replace(IdpRequestRulesTests.Request(keyed, endpoint), "IssueInstant=\"[^\"]*\"", "IssueInstant=\"2000-01-01T00:00:00Z\""));

                r.Observe("(3) 古い IssueInstant の要求", o3.Describe(), "IdP の役の MUST に無い");

                r.Step("(4) 同じ要求（同じ ID）を 2 回送る");

                string same = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.Request(keyed, endpoint));
                Outcome first = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + same));
                Outcome second = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + same));

                r.VerifyEqual("(4) 1 回目の StatusCode", Saml2.StatusSuccess, first.StatusCode);
                r.Observe("(4) 同じ ID の 2 回目", second.Describe(), "IdP の役の MUST に無い（SP の側が InResponseTo で 1 回だけにする）");

                r.Done();
            }
        }

        #endregion

        #region RT-484.3

        /// <summary>RT-484.3 Redirect の署名を、受けたままの URL 符号化で確かめる</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48403_Redirectの署名を受けたままのURL符号化で確かめる(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.3",
                    "SAML2 の IdP の役は、Redirect の署名を、受けたままの URL 符号化の値（小文字の %2f など）で確かめる",
                    "**URL 符号化は 1 通りに決まらない**ので、**受け手は、受けたままの値で署名を確かめる**（組み直してはならない。SAML Bindings §3.4.4.1）。"
                    + "**#294 で直した**（以前は組み直した URL から取っていた）が、**符号化の違う要求を送るテストは無かった。**",
                    "SAML Bindings §3.4.4.1 / #294 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string xml = IdpRequestRulesTests.Request(keyed, Saml2.RequestEndpointOf(client));

                r.Target("GET /saml2request（TestClient。SAMLRequest・SigAlg の %XX を小文字にしてから署名する）");

                string value = Regex.Replace(
                    Uri.EscapeDataString(Convert.ToBase64String(IdpRequestRulesTests.Deflate(xml))),
                    "%[0-9A-F]{2}", m => m.Value.ToLowerInvariant());
                string sigAlg = Regex.Replace(
                    Uri.EscapeDataString("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"),
                    "%[0-9A-F]{2}", m => m.Value.ToLowerInvariant());

                Assert.Contains("%3a", sigAlg);

                string signedOctets = "SAMLRequest=" + value + "&SigAlg=" + sigAlg;

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                using (RSA rsa = cert.GetRSAPrivateKey())
                {
                    byte[] sig = rsa.SignData(Encoding.ASCII.GetBytes(signedOctets), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    string query = signedOctets + "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(sig));

                    r.Step("(1) 小文字の %XX で符号化し、そのまま署名した要求は、Success");

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(1)", await client.GetAsync("/saml2request?" + query), Saml2.StatusSuccess);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-484.4

        /// <summary>RT-484.4 応答の Destination・SubjectConfirmationData の InResponseTo・Issuer、メタデータの protocolSupportEnumeration</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48404_応答のDestinationとInResponseToとメタデータの形(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.4",
                    "SAML2 の IdP の役の Success の応答で、Destination は送り先（ACS）の URL、bearer の SubjectConfirmationData の InResponseTo は要求の ID、Issuer はメタデータの entityID。メタデータは SAML 2.0 のプロトコルを広告する",
                    "**署名した HTTP-POST の応答の Destination には、送り先の URL を入れる**（SAML Bindings §3.5.5.2）。"
                    + "**要求への応答なら、bearer の SubjectConfirmationData の InResponseTo は要求の ID と一致する。Issuer は IdP の識別子**（SAML Profiles §4.1.4.2）。"
                    + "**IDPSSODescriptor の protocolSupportEnumeration は urn:oasis:names:tc:SAML:2.0:protocol を含む**（SAML Metadata §2.4.1）。",
                    "SAML Bindings §3.5.5.2 / SAML Profiles §4.1.4.2 / SAML Metadata §2.4.1 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string id = Saml2.NewId();

                r.Target("GET /saml2request（TestClient。署名して送る）・GET /samlmetadata");

                r.Step("(1) 署名した要求を送り、Success の応答を読む");

                HttpResponseMessage res = await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client,
                    Saml2.BuildAuthnRequest(id, keyed, Saml2.FormatUnspecified, Saml2.BindingPost)));
                string body = await res.Content.ReadAsStringAsync();
                Outcome o = await IdpRequestRulesTests.ReadAsync(res);

                Assert.True(o.StatusCode == Saml2.StatusSuccess, "前提: Success の応答が返ること（" + o.Describe() + "）");

                string action = WebUtility.HtmlDecode(Html.FormAttribute(body, "action") ?? "");

                r.VerifyEqual("(1) 応答の Destination（自動送信フォームの送り先）", action, o.Response.Destination);
                r.VerifyEqual("(1) 応答の Destination と、SubjectConfirmationData の Recipient", o.Response.Destination, o.Response.Recipient);
                r.VerifyEqual("(1) bearer の SubjectConfirmationData の InResponseTo（要求の ID）", id,
                    IdpRequestRulesTests.SubjectConfirmationInResponseTo(o.Response.Xml));

                r.Step("(2) メタデータの entityID と、応答の Issuer");

                XmlDocument md = IdpRequestRulesTests.LoadXml(await (await client.GetAsync("/samlmetadata")).Content.ReadAsStringAsync());

                r.VerifyEqual("(2) 応答の Issuer（メタデータの entityID）", md.DocumentElement.GetAttribute("entityID"), o.Response.Issuer);

                r.Step("(3) メタデータの IDPSSODescriptor の protocolSupportEnumeration");

                XmlElement idp = md.GetElementsByTagName("IDPSSODescriptor", "urn:oasis:names:tc:SAML:2.0:metadata")[0] as XmlElement;

                Assert.NotNull(idp);

                string pse = idp.GetAttribute("protocolSupportEnumeration");
                bool hasProtocol = Array.IndexOf(pse.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries),
                    "urn:oasis:names:tc:SAML:2.0:protocol") >= 0;

                r.Verify("(3) protocolSupportEnumeration が urn:oasis:names:tc:SAML:2.0:protocol を含む", hasProtocol,
                    "含む", hasProtocol ? "含む" : "**含まない**（" + pse + "）");

                r.Done();
            }
        }

        #endregion

        #region RT-484.6

        /// <summary>RT-484.6 署名の付け替えと、Issuer へのコメントの挿入で、署名していない値を読まない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48406_署名の付け替えとIssuerのコメントで署名していない値を読まない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.6",
                    "SAML2 の IdP の役は、署名した要求を包んだ要求・署名を付け替えた Redirect の要求・Issuer にコメントを入れた要求で、署名していない値を読まない",
                    "**署名を確かめても、読む値が署名した要素の値でなければ意味が無い**（XML Signature Wrapping。署名の参照は、署名する要求の根の要素の ID を指す。SAML Core 5.4.2）。"
                    + "**Exclusive C14N はコメントを落とす**ので、要素の値にコメントを入れても署名は合ったまま。値の一部だけを読むと、別の値と取り違える。"
                    + "**属性（AssertionConsumerServiceURL）の値にはコメントを入れられない**（XML 1.0 §2.5）ので、要素の値の Issuer に入れる。",
                    "SAML Core 5.4.2 / XML 1.0 §2.5 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);
                const string EvilAcs = "https://evil.e2e484.example/acs";

                r.Target("POST・GET /saml2request（TestClient。SpRp_RsaPfxFilePath の鍵で署名する）");

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    r.Step("(1) POST：署名した要求を、署名していない別の要求（ID と ACS URL を替えたもの）の Extensions に入れて送る");

                    string signedId = Saml2.NewId();
                    Tuple<string, string> wrapped = Saml2XmlSigner.WrapSignedRequest(
                        Saml2XmlSigner.SignRequest(Saml2.BuildAuthnRequest(signedId, keyed, Saml2.FormatUnspecified, Saml2.BindingPost, destination: endpoint), cert),
                        EvilAcs);
                    Outcome o1 = await IdpRequestRulesTests.ReadAsync(await IdpRequestRulesTests.PostAsync(client, wrapped.Item1));

                    r.Verify("(1) 500 にしない", o1.Status != 500, "500 でない", "HTTP " + o1.Status);
                    r.Verify("(1) 外側の（署名していない）要求の ID へ Success を返さない",
                        !(o1.StatusCode == Saml2.StatusSuccess && o1.Response.InResponseTo == wrapped.Item2),
                        "返さない", (o1.StatusCode == Saml2.StatusSuccess && o1.Response.InResponseTo == wrapped.Item2) ? "**返した**" : "返さない");
                    r.Verify("(1) 外側の ACS URL へ応答を送らない", o1.Response == null || o1.Response.Destination != EvilAcs,
                        "送らない", (o1.Response != null && o1.Response.Destination == EvilAcs) ? "**送る**" : "送らない");
                    r.Observe("(1) 包んだ要求の結果", o1.Describe(), "断るか、署名した要求の値で応答するか");

                    r.Step("(2) Redirect：要求 A の SigAlg・Signature を、要求 B の SAMLRequest に付け替えて送る");

                    string queryA = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.Request(keyed, endpoint));
                    string queryB = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.Request(keyed, endpoint));
                    string swapped = Saml2.ReplaceQueryValue(queryA, "SAMLRequest", Saml2.QueryValue(queryB, "SAMLRequest"));

                    await IdpRequestRulesTests.VerifyStatusAsync(r, "(2)", await client.GetAsync("/saml2request?" + swapped), Saml2.StatusRequester);

                    r.Step("(3) POST：署名した要求の Issuer の値の途中にコメントを入れて送る（署名は合ったまま）");

                    string commented = Saml2XmlSigner.WithIssuerComment(
                        Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyed, endpoint), cert), "http://".Length + 3);
                    Outcome o3 = await IdpRequestRulesTests.ReadAsync(await IdpRequestRulesTests.PostAsync(client, commented));

                    r.Verify("(3) 500 にしない", o3.Status != 500, "500 でない", "HTTP " + o3.Status);
                    r.Verify("(3) Success なら、Audience は Issuer の値の全体（コメントの前までではない）",
                        o3.StatusCode != Saml2.StatusSuccess || o3.Response.Audience == keyed,
                        "Issuer の全体", (o3.StatusCode == Saml2.StatusSuccess) ? (o3.Response.Audience == keyed ? "Issuer の全体" : "**" + o3.Response.Audience + "**") : "Success でない");
                    r.Observe("(3) コメントを入れた要求の結果", o3.Describe(), "断るか、Issuer の全体で応答するか");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-636.1

        /// <summary>RT-636.1 読めない要求は、例外を起こさずにエラー画面にし、指紋の付いた操作ログの行を書く</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63601_読めない要求はエラー画面にし操作ログに読めないと書く(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-636.1",
                    "SAML2 の IdP の役は、読めない要求（展開できない Redirect の要求・XML でない POST の要求）を、500 にせず、SP へ応答を返さずにエラー画面にし、操作ログに読めない要求の行を書く",
                    "**読めない要求は、Issuer も ACS URL も読めないので、応答を返す先が決まらない**（返す先は、常に Issuer の登録の値。#276）。"
                    + "**SP へ応答を返さず、エラー画面にする**（MPAS の作り）。"
                    + "**以前は、要求の XML が無いまま応答を作り、`NullReferenceException` を `catch` で受けてエラー画面にしていた**ので、"
                    + "操作ログに「SAML2 のエラー応答を作れなかった」が出て、本当に作れなかった場合と見分けられなかった（#636）。"
                    + "**操作ログの行は、受けた `SAMLRequest` の値の指紋で引く**（要求に ID が無い。#631 の部品 `SiteLog`）。"
                    + "**画面は直す前と同じなので、直したことは、この行で測る**（直す前の版には行が無い）",
                    "設計：#276 / #636");

                r.Target("GET・POST /saml2request（署名しない。値は毎回変え、前の実行の行に当たらないようにする）");

                r.Step("(1) Redirect：SAMLRequest が DEFLATE で展開できない（ASCII の文字列を base64 にしただけ）");

                string notDeflate = Convert.ToBase64String(Encoding.ASCII.GetBytes("not a deflated SAML request " + Guid.NewGuid().ToString("N")));
                Outcome redirect = await IdpRequestRulesTests.ReadAsync(
                    await client.GetAsync("/saml2request?SAMLRequest=" + Uri.EscapeDataString(notDeflate)));

                await IdpRequestRulesTests.VerifyUnreadableAsync(r, client, "(1)", redirect, notDeflate);

                r.Step("(2) POST：SAMLRequest が XML でない（閉じない要素の文字列を base64 にしただけ）");

                string notXml = Convert.ToBase64String(Encoding.UTF8.GetBytes("<samlp:AuthnRequest " + Guid.NewGuid().ToString("N")));
                Outcome post = await IdpRequestRulesTests.ReadAsync(await client.PostFormAsync("/saml2request",
                    new Dictionary<string, string>() { { "SAMLRequest", notXml } }));

                await IdpRequestRulesTests.VerifyUnreadableAsync(r, client, "(2)", post, notXml);

                r.Done();
            }
        }

        /// <summary>
        /// 読めない要求を、500 にせず、SP へ応答を返さずにエラー画面にし、操作ログに読めない要求の行を書いたことを確かめる（#636）
        /// </summary>
        /// <param name="r">TestReport</param>
        /// <param name="client">IdPClient（構成ファイルからログの場所を引く）</param>
        /// <param name="step">段の番号</param>
        /// <param name="o">結果</param>
        /// <param name="samlRequest">送った `SAMLRequest` の値（URL の符号化を戻したもの）</param>
        /// <returns>Task</returns>
        /// <remarks>**操作ログを読めない配備では、行の確かめだけを観測に落とす**（#631 の決め。画面の確かめは残す）。</remarks>
        private static async Task VerifyUnreadableAsync(TestReport r, IdPClient client, string step, Outcome o, string samlRequest)
        {
            r.Verify(step + " 500 にしない", o.Status != 500, "500 でない", "HTTP " + o.Status);
            r.Verify(step + " SP へ応答を返さず、エラー画面にする", o.Response == null && o.ErrorScreen,
                "エラー画面", o.Describe());

            SiteLog.Refusal line = await SiteLog.UnreadableSaml2RequestAsync(client.Config, samlRequest);

            if (!line.Readable)
            {
                r.Observe(step + " 操作ログの、読めない要求の行（操作ログを読めないので観測）", "読めない（" + line.WhyUnreadable + "）", "期待は Unreadable");
                return;
            }

            r.VerifyEqual(step + " 操作ログに、受けた値の指紋の付いた、読めない要求の行が在る", "Unreadable",
                line.Code ?? "（その要求の行が無い）");
        }

        #endregion

        #region RT-635.1

        /// <summary>RT-635.1 展開すると上限を超える Redirect の要求を、500 にせず断る</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT63501_展開すると上限を超えるRedirectの要求を断る(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-635.1",
                    "SAML2 の IdP の役は、縮めると小さく、展開すると上限（256 KB）を超える HTTP-Redirect Binding の要求を、500 にせず断る。上限の内の大きさなら、同じ要求が通る",
                    "**Redirect Binding のメッセージは DEFLATE で縮めて送られ、受け手は署名を確かめる前に展開する**（SAML Bindings §3.4.4.1）。"
                    + "**展開した後の大きさに上限が無いと、縮めた小さな要求でメモリを使い切らせられる**（ほかの実装の GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5 の型）。"
                    + "**OpenTouryo#863 で、Open棟梁 の部品（`SAML2Bindings.DecodeRedirect`）が上限（既定 256 KB）を持ち、超えたものを読めないものとして扱う。**"
                    + "**以前は上限が無く、URL の長さの上限だけで抑えていた**（#635）。"
                    + "要求の大きさは、根の閉じタグの前のコメントで決める（同じ文字の並びなので、512 KB でも縮めると 1 KB に満たない）。"
                    + "**対照に、上限の内の大きさ（192 KB）の同じ形の要求が Success になる**ことを見る（断ったのが大きさのためであることを示す）。"
                    + "**読めない要求は、応答を返す先が決まらないので、SP へ応答を返さずにエラー画面にし、操作ログに読めない要求の行を書く**（#636。行は受けた値の指紋で引く）",
                    "SAML Bindings §3.4.4.1 / OpenTouryo#863 / #635 / #636");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。クエリを署名する）");

                r.Step("(1) 対照：展開すると 192 KB（上限の内）の要求は、Success");

                Outcome within = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client,
                    Saml2.WithPaddingComment(IdpRequestRulesTests.Request(keyed, endpoint), 192 * 1024))));

                r.VerifyEqual("(1) StatusCode", Saml2.StatusSuccess, within.StatusCode);

                r.Step("(2) 展開すると 512 KB（上限の 2 倍）の要求は、500 にせず、Success を返さない");

                string overQuery = Saml2.SignedRequestQuery(client,
                    Saml2.WithPaddingComment(IdpRequestRulesTests.Request(keyed, endpoint), 2 * Saml2.MaxInflatedSize));

                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                Outcome over = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + overQuery));
                sw.Stop();

                r.Verify("(2) Success を返さない", over.StatusCode != Saml2.StatusSuccess, "返さない", over.Describe());

                //  **読めない要求は、ACS URL も読めない**ので、SP へ応答を返さず、エラー画面にする（#636。MPAS の作り）。
                await IdpRequestRulesTests.VerifyUnreadableAsync(r, client, "(2)", over, Saml2.QueryValue(overQuery, "SAMLRequest"));

                r.Observe("(2) 要した時間", ((int)sw.Elapsed.TotalMilliseconds) + " ミリ秒", "展開を上限で打ち切る");

                r.Done();
            }
        }

        #endregion

        #region RT-484.7

        /// <summary>RT-484.7 XXE・外部の DTD・パラメタ実体・XML 爆弾を含む要求を断り、外へ取りに行かない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48407_DTDを使う攻撃の要求を断り外へ取りに行かない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (LocalHttpProbe probe = new LocalHttpProbe())
            {
                TestReport r = this.Report("RT-484.7",
                    "SAML2 の IdP の役は、XXE・外部の DTD・パラメタ実体・XML 爆弾を含む要求（Redirect・POST）を、500 にせず断り、実体の URL を取りに行かない",
                    "**外から受けた XML の DTD を処理すると、外部の実体を取りに行き（XXE）、実体の展開でメモリと時間を使い切る（XML 爆弾）**。"
                    + "**OpenTouryo#770 で、部品は DTD を含む XML を断るようになった**（`RT-529.2` は害の無い内部の実体だけを測る）。"
                    + "**ここでは、取りに行く型・展開する型を当て、取りに行かないことを、テスト自身が受ける URL で数える。**",
                    "OpenTouryo#770 / #529 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET・POST /saml2request（TestClient。実体の URL は、テストが受ける " + "http://127.0.0.1:<空いたポート>/xxe/…）");

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    int i = 0;

                    foreach (Tuple<string, Func<string, string, string>> attack in XmlDtdAttacks.All)
                    {
                        i++;
                        string step = "(" + i + ") " + attack.Item1;

                        r.Step(step + "：Redirect（クエリを署名）と POST（XML の中に署名した要求に足す）");

                        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                        Outcome redirect = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client,
                            attack.Item2(IdpRequestRulesTests.Request(keyed, endpoint), probe.Url("/xxe/redirect/" + i)))));
                        Outcome post = await IdpRequestRulesTests.ReadAsync(await IdpRequestRulesTests.PostAsync(client,
                            attack.Item2(Saml2XmlSigner.SignRequest(IdpRequestRulesTests.Request(keyed, endpoint), cert), probe.Url("/xxe/post/" + i))));
                        sw.Stop();

                        r.Verify(step + " 500 にしない", redirect.Status != 500 && post.Status != 500, "500 でない",
                            "Redirect HTTP " + redirect.Status + " / POST HTTP " + post.Status);
                        r.Verify(step + " Success を返さない",
                            redirect.StatusCode != Saml2.StatusSuccess && post.StatusCode != Saml2.StatusSuccess,
                            "返さない", "Redirect " + redirect.Describe() + " / POST " + post.Describe());
                        r.Verify(step + " 2 つの要求が 30 秒以内に終わる（展開しない）", sw.Elapsed.TotalSeconds < 30,
                            "30 秒未満", ((int)sw.Elapsed.TotalSeconds < 30) ? "30 秒未満" : "**" + (int)sw.Elapsed.TotalSeconds + " 秒**");
                    }
                }

                r.Step("(" + (XmlDtdAttacks.All.Count + 1) + ") 実体・DTD の URL に、テスト対象が取りに来ていない");

                //  **数える仕組みが働くこと**（来れば数える）を、テスト自身が取りに行って確かめる。
                //  テスト対象から 127.0.0.1 に届くことは、`RT-484.8` の対照（配ったメタデータを取りに来る）が示す。
                using (HttpClient self = new HttpClient())
                {
                    await self.GetAsync(probe.Url("/probe-check"));
                }

                r.Verify("数える仕組みが働く（テスト自身が 1 回取りに行った）", probe.HitsUnder("/probe-check") == 1,
                    "1", probe.HitsUnder("/probe-check").ToString());

                int hits = probe.HitsUnder("/xxe/");

                r.Verify("実体・DTD の URL に来た数", hits == 0, "0", hits.ToString());

                r.Done();
            }
        }

        #endregion

        #region RT-484.5

        /// <summary>RT-484.5 メタデータの根の要素が、有効期間（validUntil か cacheDuration）を持つ</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT48405_メタデータの根の要素が有効期間を持つ(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-484.5",
                    "SAML2 の IdP の役のメタデータの根の要素が、有効期間（validUntil か cacheDuration）を持つ",
                    "**#484 の要求の一覧で見つけた不適合を観測していた**（#537 は直して RT-537.1 に、#535 は RT-535.* に、#536 は RT-536.* に、#538 は RT-538.1 にした）。"
                    + "**メタデータの有効期間は、Open棟梁 の部品の雛形に無かった**（OpenTouryo#793。部品が `cacheDuration` を入れるようになったので、#539 で検証に上げた）。"
                    + "対照（何も足さない要求が Success）も見る",
                    "SAML Core 3.4.1 / SAML Core 3.4.1.1 / SAML Metadata §2.3.2 / #484");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。署名して送る）・GET /samlmetadata");

                r.Step("(1) 対照：何も足さない要求は、Success");

                Outcome control = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint));

                r.VerifyEqual("(1) StatusCode", Saml2.StatusSuccess, control.StatusCode);

                r.Step("(2) メタデータの根の要素の validUntil・cacheDuration");

                XmlDocument md = IdpRequestRulesTests.LoadXml(await (await client.GetAsync("/samlmetadata")).Content.ReadAsStringAsync());
                bool hasValidity = md.DocumentElement.HasAttribute("validUntil") || md.DocumentElement.HasAttribute("cacheDuration");

                r.Verify("(2) validUntil か cacheDuration が在る（SAML Metadata §2.3.2。OpenTouryo#793）", hasValidity,
                    "在る", hasValidity ? "在る" : "**無い**");

                //  **値は部品の既定（`PT1H`）で、配備ごとに決める項目ではない**ので、観測に留める。
                r.Observe("(2) cacheDuration の値", md.DocumentElement.HasAttribute("cacheDuration") ? md.DocumentElement.GetAttribute("cacheDuration") : "（無い）");

                r.Done();
            }
        }

        #endregion

        #region RT-538.1

        /// <summary>RT-538.1 受けられない NameIDPolicy の形式には、エラーの応答で Assertion を入れない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53801_受けられないNameIDPolicyの形式にはエラーの応答を返す(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-538.1",
                    "SAML2 の IdP の役は、受けられない NameIDPolicy の形式（知らない形式・encrypted・transient）に、Requester のエラーの応答を返し、Assertion を入れない",
                    "**NameIDPolicy の中身を理解できない・受けられないなら、エラーの Status の応答を返さなければならない。** encrypted は EncryptedID を入れなければならないが、作れない。"
                    + "transient は使い捨ての識別子を作れない。**以前は unspecified に倒して Success を返していた**（encrypted は平文で、transient は変わらない識別子で）。"
                    + "**状態コードは Requester、2 段目は InvalidNameIDPolicy**（#538 では Open棟梁 の部品が書けず Requester だけだった。OpenTouryo#794 の後、#539 で足した）。受ける 3 つの形式は、その形式で Success。",
                    "SAML Core 3.4.1.1 / SAML Core 3.2.2.2 / #538");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。既定のテスト利用者でサインイン済み）");

                r.Step("(1) 対照：受ける形式（unspecified・emailAddress・persistent）は、その形式で Success");

                foreach (string format in new[] { Saml2.FormatUnspecified, Saml2.FormatEmailAddress, Saml2.FormatPersistent })
                {
                    Outcome ok = await IdpRequestRulesTests.SendSignedAsync(client,
                        Saml2.BuildAuthnRequest(Saml2.NewId(), keyed, format, Saml2.BindingPost, destination: endpoint));

                    r.VerifyEqual("(1) StatusCode（" + format + "）", Saml2.StatusSuccess, ok.StatusCode);
                    r.VerifyEqual("(1) NameID の形式（" + format + "）", format, (ok.Response == null) ? "" : ok.Response.NameIdFormat);
                }

                r.Step("(2) 受けられない形式は、Requester のエラーの応答で、Assertion を入れない");

                foreach (string format in new[] {
                    "urn:example:e2e538:unknown",
                    "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted",
                    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" })
                {
                    string requestId = Saml2.NewId();
                    Outcome refused = await IdpRequestRulesTests.SendSignedAsync(client,
                        Saml2.BuildAuthnRequest(requestId, keyed, format, Saml2.BindingPost, destination: endpoint));

                    r.VerifyEqual("(2) StatusCode（" + format + "）", Saml2.StatusRequester, refused.StatusCode);
                    r.VerifyEqual("(2) 2 段目の StatusCode（" + format + "。OpenTouryo#794・#539）", Saml2.StatusInvalidNameIDPolicy, refused.SecondLevelStatusCode);
                    r.Verify("(2) Assertion を入れない（" + format + "）", refused.Response != null && !refused.Response.HasAssertion,
                        "入れない", refused.Describe());
                    r.VerifyEqual("(2) InResponseTo（" + format + "）", requestId, (refused.Response == null) ? "" : refused.Response.InResponseTo);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-537.1

        /// <summary>RT-537.1 要求の Subject が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53701_要求のSubjectが今の利用者と一致しなければAssertionを返さない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-537.1",
                    "SAML2 の IdP の役は、要求の Subject が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない",
                    "**要求に Subject が在れば、応答の Assertion の Subject は、それと強く一致する**（NameID の値と Format が同じ。"
                    + "NameIDPolicy で別の形式を求めたなら、同じ利用者を指す）。**一致しなければ、エラーの応答で Assertion を入れない。**"
                    + "**以前は Subject を読まず、別の利用者を名指しした要求にも、今の利用者の Assertion を返していた。**",
                    "SAML Core 3.4.1.4 / SAML Core 3.3.4 / SAML Profiles §4.1.4.1 / #537");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。既定のテスト利用者でサインイン済み）");

                r.Step("(1) 対照：Subject の無い要求は、Success（emailAddress・persistent・unspecified の NameID を控える）");

                Outcome ownEmail = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, null));
                Outcome ownPersistent = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatPersistent, null));
                Outcome ownUnspecified = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatUnspecified, null));

                r.VerifyEqual("(1) emailAddress の StatusCode", Saml2.StatusSuccess, ownEmail.StatusCode);
                r.VerifyEqual("(1) persistent の StatusCode", Saml2.StatusSuccess, ownPersistent.StatusCode);
                r.VerifyEqual("(1) unspecified の StatusCode", Saml2.StatusSuccess, ownUnspecified.StatusCode);

                string email = ownEmail.Response.NameId;
                string persistent = ownPersistent.Response.NameId;
                string unspecified = ownUnspecified.Response.NameId;

                r.Verify("(1) 3 つの形式の NameID が互いに違う（形式の取り違えを見分けられる）",
                    email != persistent && email != unspecified && persistent != unspecified, "違う", "同じものが在る");

                r.Step("(2) 今の利用者を、同じ形式で名指しした要求は、Success で、同じ NameID を返す");

                Outcome sameEmail = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, email)));
                Outcome samePersistent = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatPersistent, IdpRequestRulesTests.Subject(Saml2.FormatPersistent, persistent)));
                Outcome sameUnspecified = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatUnspecified, IdpRequestRulesTests.Subject(null, unspecified)));

                IdpRequestRulesTests.VerifyIssuedTo(r, "(2) emailAddress", sameEmail, Saml2.FormatEmailAddress, email, "名指しの NameID");
                IdpRequestRulesTests.VerifyIssuedTo(r, "(2) persistent", samePersistent, Saml2.FormatPersistent, persistent, "名指しの NameID");
                IdpRequestRulesTests.VerifyIssuedTo(r, "(2) unspecified（Format の無い NameID）", sameUnspecified, Saml2.FormatUnspecified, unspecified, "名指しの NameID");

                r.Step("(3) 別の利用者を名指しした要求は、Requester で、Assertion を入れない");

                Outcome other = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, "nobody-537@example.org")));
                IdpRequestRulesTests.VerifyRefused(r, "(3) 別の利用者（emailAddress）", other);

                Outcome otherPersistent = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatPersistent, IdpRequestRulesTests.Subject(Saml2.FormatPersistent, persistent + "x")));
                IdpRequestRulesTests.VerifyRefused(r, "(3) 別の値（persistent）", otherPersistent);

                r.Step("(4) NameIDPolicy で別の形式を求めたなら、同じ利用者を指せば Success（求めた形式で返す）、違えば Requester");

                Outcome crossOwn = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatPersistent, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, email)));
                IdpRequestRulesTests.VerifyIssuedTo(r, "(4) emailAddress で名指し・persistent を求める", crossOwn, Saml2.FormatPersistent, persistent, "今の利用者の persistent の NameID");

                Outcome crossOther = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatPersistent, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, "nobody-537@example.org")));
                IdpRequestRulesTests.VerifyRefused(r, "(4) 別の利用者を emailAddress で名指し・persistent を求める", crossOther);

                r.Step("(5) NameIDPolicy が無ければ、名指しの形式で返す（形式を変えてよいのは NameIDPolicy で求めたときだけ）");

                Outcome noPolicy = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, null, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, email)));
                IdpRequestRulesTests.VerifyIssuedTo(r, "(5) emailAddress で名指し・NameIDPolicy なし", noPolicy, Saml2.FormatEmailAddress, email, "名指しの NameID");

                r.Step("(6) 値は今の利用者でも、形式の違う名指しは Requester（メアドを unspecified として名指しする）");

                Outcome wrongFormat = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatUnspecified, IdpRequestRulesTests.Subject(Saml2.FormatUnspecified, email)));
                IdpRequestRulesTests.VerifyRefused(r, "(6) メアドを unspecified で名指し", wrongFormat);

                r.Step("(7) 照らせない名指し（修飾子付きの NameID・EncryptedID・transient・holder-of-key の SubjectConfirmation）は Requester");

                Outcome qualified = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:NameID Format=\"" + Saml2.FormatEmailAddress + "\" SPNameQualifier=\"" + keyed + "\">" + WebUtility.HtmlEncode(email) + "</saml:NameID></saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(7) SPNameQualifier 付きの NameID", qualified);

                Outcome encrypted = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:EncryptedID><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedID></saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(7) EncryptedID", encrypted);

                Outcome transient = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        IdpRequestRulesTests.Subject("urn:oasis:names:tc:SAML:2.0:nameid-format:transient", unspecified)));
                IdpRequestRulesTests.VerifyRefused(r, "(7) transient の NameID", transient);

                Outcome hok = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:NameID Format=\"" + Saml2.FormatEmailAddress + "\">" + WebUtility.HtmlEncode(email) + "</saml:NameID>"
                        + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:holder-of-key\" /></saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(7) holder-of-key の SubjectConfirmation", hok);

                r.Step("(8) 中身の無い bearer の SubjectConfirmation を添えた、今の利用者の名指しは Success");

                Outcome bearer = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:NameID Format=\"" + Saml2.FormatEmailAddress + "\">" + WebUtility.HtmlEncode(email) + "</saml:NameID>"
                        + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\" /></saml:Subject>"));
                IdpRequestRulesTests.VerifyIssuedTo(r, "(8) bearer を添えた名指し", bearer, Saml2.FormatEmailAddress, email, "名指しの NameID");

                r.Step("(9) 識別子の無い Subject（中身の無い bearer の SubjectConfirmation だけ）は、照らす利用者が無いので Success");

                Outcome noId = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\" /></saml:Subject>"));
                IdpRequestRulesTests.VerifyIssuedTo(r, "(9) 識別子の無い Subject", noId, Saml2.FormatEmailAddress, email, "今の利用者の NameID");

                r.Step("(10) 今の利用者の名指しでも、形の崩れた Subject（Subject が 2 つ・NameID が 2 つ・子の要素を持つ NameID・前後に空白を足した NameID・中身を持つ bearer の SubjectConfirmation）は Requester");

                string own = IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, email);
                string ownNameId = "<saml:NameID Format=\"" + Saml2.FormatEmailAddress + "\">" + WebUtility.HtmlEncode(email) + "</saml:NameID>";

                Outcome twoSubjects = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, own + own));
                IdpRequestRulesTests.VerifyRefused(r, "(10) Subject が 2 つ", twoSubjects);

                Outcome twoNameIds = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, "<saml:Subject>" + ownNameId + ownNameId + "</saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(10) NameID が 2 つ", twoNameIds);

                Outcome childElement = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject><saml:NameID Format=\"" + Saml2.FormatEmailAddress + "\">" + WebUtility.HtmlEncode(email) + "<saml:Issuer>x</saml:Issuer></saml:NameID></saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(10) 子の要素を持つ NameID", childElement);

                Outcome padded = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress, IdpRequestRulesTests.Subject(Saml2.FormatEmailAddress, " " + email + " ")));
                IdpRequestRulesTests.VerifyRefused(r, "(10) 前後に空白を足した NameID", padded);

                Outcome bearerWithData = await IdpRequestRulesTests.SendSignedAsync(client,
                    IdpRequestRulesTests.Request(keyed, endpoint, Saml2.FormatEmailAddress,
                        "<saml:Subject>" + ownNameId
                        + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Address=\"192.0.2.1\" /></saml:SubjectConfirmation></saml:Subject>"));
                IdpRequestRulesTests.VerifyRefused(r, "(10) 中身を持つ bearer の SubjectConfirmation", bearerWithData);

                r.Done();
            }
        }

        /// <summary>要求の XML（Subject を Issuer の後ろに入れる。RT-537.1）</summary>
        /// <param name="issuer">Issuer</param>
        /// <param name="destination">Destination</param>
        /// <param name="nameIdPolicy">NameIDPolicy の Format（null なら要素を入れない）</param>
        /// <param name="subject">Subject の XML（null なら入れない）</param>
        /// <returns>XML</returns>
        private static string Request(string issuer, string destination, string nameIdPolicy, string subject)
        {
            string xml = Saml2.BuildAuthnRequest(Saml2.NewId(), issuer, nameIdPolicy, Saml2.BindingPost, destination: destination);
            return (subject == null) ? xml : xml.Replace("</saml:Issuer>", "</saml:Issuer>" + subject);
        }

        /// <summary>Subject の XML</summary>
        /// <param name="format">NameID の Format（null なら属性を入れない）</param>
        /// <param name="nameId">NameID の値</param>
        /// <returns>XML</returns>
        private static string Subject(string format, string nameId)
        {
            return "<saml:Subject><saml:NameID" + ((format == null) ? "" : " Format=\"" + format + "\"") + ">"
                + WebUtility.HtmlEncode(nameId) + "</saml:NameID></saml:Subject>";
        }

        /// <summary>Success で、決まった形式と NameID の Assertion を返したことを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="step">段</param>
        /// <param name="o">結果</param>
        /// <param name="format">期待する形式</param>
        /// <param name="nameId">期待する NameID</param>
        /// <param name="nameIdLabel">報告に書く NameID の呼び名（値は利用者ごとに違うので書かない）</param>
        private static void VerifyIssuedTo(TestReport r, string step, Outcome o, string format, string nameId, string nameIdLabel)
        {
            r.VerifyEqual(step + " StatusCode", Saml2.StatusSuccess, o.StatusCode);

            bool has = o.Response != null && o.Response.HasAssertion;

            r.VerifyEqual(step + " NameID の形式", format, has ? o.Response.NameIdFormat : "（Assertion なし）");
            r.Verify(step + " NameID", has && o.Response.NameId == nameId, nameIdLabel,
                !has ? "（Assertion なし）" : (o.Response.NameId == nameId ? nameIdLabel : "**別の NameID**"));
        }

        /// <summary>Requester（2 段目は UnknownPrincipal）で、Assertion を入れないことを確かめる（#537・#539）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="step">段</param>
        /// <param name="o">結果</param>
        private static void VerifyRefused(TestReport r, string step, Outcome o)
        {
            r.Verify(step + " HTTP のエラーの状態コードで示さない", o.Status < 400, "400 未満", "HTTP " + o.Status);
            r.VerifyEqual(step + " StatusCode", Saml2.StatusRequester, o.StatusCode);
            r.VerifyEqual(step + " 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）", Saml2.StatusUnknownPrincipal, o.SecondLevelStatusCode);
            r.Verify(step + " Assertion を入れない", o.Response == null || !o.Response.HasAssertion,
                "入れない", (o.Response != null && o.Response.HasAssertion) ? "**入れている**" : "入れない");
        }

        #endregion

        #region RT-535

        /// <summary>RT-535.1 ForceAuthn="true" の Redirect の要求は、サインイン済みでも再認証を求め、再認証の後に応答する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53501_ForceAuthnのRedirectの要求はサインイン済みでも再認証を求める(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-535.1",
                    "SAML2 の IdP の役は、ForceAuthn=\"true\" の Redirect の要求に、サインイン済みでも再認証を求め、再認証の後に応答する",
                    "**ForceAuthn=\"true\" は、前のセキュリティ コンテキストに頼らず、利用者を直に認証せよという指定。**"
                    + "**OIDC の prompt=login と同じく、この要求の印を残してサインアウトし、同じ要求へ戻す**（戻った要求は未サインインなので、サインインの画面へ送られる）。"
                    + "**印は要求ごと**（別の要求の ForceAuthn は、また再認証を求める）。**以前は読んでおらず、今のセッションのまま Assertion を返していた。**",
                    "SAML Core 3.4.1 / SAML Profiles §4.1.3.4 / #535");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。既定のテスト利用者でサインイン済み）");

                r.Step("(1) 対照：ForceAuthn の無い要求は、Success");

                Outcome control = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint));
                r.VerifyEqual("(1) StatusCode", Saml2.StatusSuccess, control.StatusCode);

                r.Step("(2) ForceAuthn=\"true\" の要求は、応答を返さず、同じ口へ戻す（サインアウトされる）");

                string query = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint));
                HttpResponseMessage first = await client.GetAsync("/saml2request?" + query);
                Outcome firstOutcome = await IdpRequestRulesTests.ReadAsync(first);

                r.Verify("(2) SP へ応答を返さない", firstOutcome.Response == null,
                    "返さない", (firstOutcome.Response == null) ? "返さない" : "**返した**（" + firstOutcome.Describe() + "）");
                r.Verify("(2) 同じ口（/saml2request）へ戻す", firstOutcome.Location.EndsWith("/saml2request"),
                    "/saml2request へ", firstOutcome.Describe());

                r.Step("(3) 戻った先は、サインインの画面（サインアウトされている）");

                HttpResponseMessage back = await client.GetAsync(first.Headers.Location.OriginalString);
                string toLogin = (back.Headers.Location == null) ? "" : back.Headers.Location.OriginalString;

                r.Verify("(3) サインインの画面へ送る", toLogin.Contains("/Account/Login"),
                    "/Account/Login へ", string.IsNullOrEmpty(toLogin) ? "**移らない**（HTTP " + (int)back.StatusCode + "）" : toLogin.Split('?')[0]);

                r.Step("(4) サインインし直すと、同じ要求に Success を返す（印が効いている。繰り返さない）");

                await client.SignInAsync(force: true);

                Outcome after = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + query));

                r.VerifyEqual("(4) StatusCode", Saml2.StatusSuccess, after.StatusCode);
                r.Verify("(4) Assertion を返す", after.Response != null && after.Response.HasAssertion,
                    "返す", after.Describe());

                r.Step("(5) 応答を返した要求を、すぐもう一度送っても、また再認証を求める（応答を返すときに印を消している。印は一度きり）");

                Outcome replayed = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + query));

                r.Verify("(5) SP へ応答を返さず、同じ口へ戻す", replayed.Response == null && replayed.Location.EndsWith("/saml2request"),
                    "返さない ＋ /saml2request へ", replayed.Describe());

                r.Step("(6) 別の ForceAuthn の要求も、再認証を求める（印は要求ごと）");

                await client.SignInAsync(force: true);

                Outcome another = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint));

                r.Verify("(6) SP へ応答を返さず、同じ口へ戻す", another.Response == null && another.Location.EndsWith("/saml2request"),
                    "返さない ＋ /saml2request へ", another.Describe());

                r.Done();
            }
        }

        /// <summary>RT-535.2 ForceAuthn="true" の POST の要求は、サインイン済みでも再認証を求め、再認証の後に続きの口で応答する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53502_ForceAuthnのPOSTの要求はサインイン済みでも再認証を求める(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-535.2",
                    "SAML2 の IdP の役は、ForceAuthn=\"true\" の POST の要求に、サインイン済みでも再認証を求め、再認証の後に続きの口で応答する",
                    "**POST の要求は、サインアウトの後に預け直し、続きの口（#448）へ送る。** 続きの口は未サインインなのでサインインの画面へ送り、"
                    + "**サインインの後に、預けた要求で応答する。**",
                    "SAML Core 3.4.1 / SAML Profiles §4.1.3.4 / #535");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("POST /saml2request（TestClient。SP の鍵で署名して HTTP-POST Binding で送る。HttpClient なので認証 Cookie が付く）");

                r.Step("(1) ForceAuthn=\"true\" の POST の要求は、応答を返さず、続きの口へ送る");

                HttpResponseMessage first;

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    first = await IdpRequestRulesTests.PostAsync(client,
                        Saml2XmlSigner.SignRequest(IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint), cert));
                }

                Outcome firstOutcome = await IdpRequestRulesTests.ReadAsync(first);
                string resume = (first.Headers.Location == null) ? "" : first.Headers.Location.OriginalString;

                r.Verify("(1) SP へ応答を返さない", firstOutcome.Response == null,
                    "返さない", (firstOutcome.Response == null) ? "返さない" : "**返した**（" + firstOutcome.Describe() + "）");
                r.Verify("(1) 続きの口（saml2_resume）へ送る", resume.Contains("saml2_resume=1"),
                    "/saml2request?saml2_resume=1 へ", firstOutcome.Describe());

                r.Step("(2) 続きの口は、サインインの画面へ送る（サインアウトされている）");

                HttpResponseMessage back = await client.GetAsync(resume);
                string toLogin = (back.Headers.Location == null) ? "" : back.Headers.Location.OriginalString;

                r.Verify("(2) サインインの画面へ送る", toLogin.Contains("/Account/Login"),
                    "/Account/Login へ", string.IsNullOrEmpty(toLogin) ? "**移らない**（HTTP " + (int)back.StatusCode + "）" : toLogin.Split('?')[0]);

                r.Step("(3) サインインし直すと、続きの口が、預けた要求に Success を返す");

                await client.SignInAsync(force: true);

                Outcome after = await IdpRequestRulesTests.ReadAsync(await client.GetAsync(resume));

                r.VerifyEqual("(3) StatusCode", Saml2.StatusSuccess, after.StatusCode);
                r.Verify("(3) Assertion を返す", after.Response != null && after.Response.HasAssertion,
                    "返す", after.Describe());

                r.Done();
            }
        }

        /// <summary>RT-535.3 未サインインで来た ForceAuthn="true" の要求は、1 回のサインインで応答する</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53503_未サインインのForceAuthnの要求は1回のサインインで応答する(string targetKey)
        {
            using (IdPClient owner = await this.SignedInClientAsync(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-535.3",
                    "SAML2 の IdP の役は、未サインインで来た ForceAuthn=\"true\" の要求に、1 回のサインインで応答する",
                    "**未サインインのトップレベルの GET なら、これからサインインするので、ForceAuthn は満たされる。**"
                    + "**サインインへ送る前に印を残す**（残さないと、サインインの後にもう一度サインアウトさせ、2 回サインインさせることになる）。",
                    "SAML Core 3.4.1 / #535");

                string keyed = "http://" + Flows.Registration(owner, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(owner);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。サインインしていないブラウザ）");

                r.Step("(1) ForceAuthn=\"true\" の要求は、サインインの画面へ送る");

                string query = Saml2.SignedRequestQuery(client, IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint));
                HttpResponseMessage first = await client.GetAsync("/saml2request?" + query);
                string toLogin = (first.Headers.Location == null) ? "" : first.Headers.Location.OriginalString;

                r.Verify("(1) サインインの画面へ送る", toLogin.Contains("/Account/Login"),
                    "/Account/Login へ", string.IsNullOrEmpty(toLogin) ? "**移らない**（HTTP " + (int)first.StatusCode + "）" : toLogin.Split('?')[0]);

                r.Step("(2) サインインすると、同じ要求に Success を返す（もう一度サインアウトさせない）");

                await client.SignInAsync();

                Outcome after = await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + query));

                r.VerifyEqual("(2) StatusCode", Saml2.StatusSuccess, after.StatusCode);
                r.Verify("(2) Assertion を返す", after.Response != null && after.Response.HasAssertion,
                    "返す", after.Describe());

                r.Done();
            }
        }

        /// <summary>RT-535.4 SP のサイトからの POST（認証 Cookie が付かない）の ForceAuthn の要求でも、サインイン済みの利用者に再認証を求める</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53504_認証Cookieの付かないPOSTのForceAuthnでもサインイン済みの利用者に再認証を求める(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (IdPClient crossSite = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-535.4",
                    "SAML2 の IdP の役は、SP のサイトからの POST（認証 Cookie が付かない）の ForceAuthn=\"true\" の要求でも、サインイン済みの利用者に再認証を求める",
                    "**SP のサイトからの POST には認証 Cookie（SameSite=Lax）が付かない**ので、IdP はサインイン済みかを決められず、要求を預けて続きの口（GET）へ送る（#456）。"
                    + "**ここで再認証の印を残すと、続きの口でサインイン済みの利用者が、再認証なしに通る。** **続きの口で、Cookie を見て再認証を求める。**",
                    "SAML Core 3.4.1 / #535 / #456");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("POST /saml2request（Cookie の無いブラウザで送る＝認証 Cookie の付かない POST）→ その応答が書いた Cookie をすべて、サインイン済みのブラウザに写して、続きの口へ");

                r.Step("(1) 認証 Cookie の付かない POST の ForceAuthn の要求は、預けて続きの口へ送る");

                HttpResponseMessage posted;

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    posted = await IdpRequestRulesTests.PostAsync(crossSite,
                        Saml2XmlSigner.SignRequest(IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint), cert));
                }

                string resume = (posted.Headers.Location == null) ? "" : posted.Headers.Location.OriginalString;

                r.Verify("(1) 続きの口（saml2_resume）へ送る", resume.Contains("saml2_resume=1"),
                    "続きの口へ", string.IsNullOrEmpty(resume) ? "**移らない**（HTTP " + (int)posted.StatusCode + "）" : resume.Split('?')[0]);

                r.Step("(2) その応答が書いた Cookie（預けた要求など）をすべて持つ、サインイン済みのブラウザの続きの口は、応答を返さず、再認証を求める");

                client.CopyCookiesFrom(crossSite);

                HttpResponseMessage first = await client.GetAsync(resume);
                Outcome firstOutcome = await IdpRequestRulesTests.ReadAsync(first);
                string again = (first.Headers.Location == null) ? "" : first.Headers.Location.OriginalString;

                r.Verify("(2) SP へ応答を返さない（再認証なしに通らない）", firstOutcome.Response == null,
                    "返さない", (firstOutcome.Response == null) ? "返さない" : "**返した**（" + firstOutcome.Describe() + "）");
                r.Verify("(2) 続きの口へ戻す（預け直してサインアウト）", again.Contains("saml2_resume=1"),
                    "続きの口へ", firstOutcome.Describe());

                r.Step("(3) サインインし直すと、続きの口が、預けた要求に Success を返す");

                await client.SignInAsync(force: true);

                Outcome after = await IdpRequestRulesTests.ReadAsync(await client.GetAsync(resume));

                r.VerifyEqual("(3) StatusCode", Saml2.StatusSuccess, after.StatusCode);
                r.Verify("(3) Assertion を返す", after.Response != null && after.Response.HasAssertion, "返す", after.Describe());

                r.Done();
            }
        }

        /// <summary>RT-535.5 ForceAuthn と IsPassive の両方が true の要求では、サインイン済みの利用者をサインアウトさせない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53505_ForceAuthnとIsPassiveの両方が付いた要求ではサインアウトさせない(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            {
                TestReport r = this.Report("RT-535.5",
                    "SAML2 の IdP の役は、ForceAuthn と IsPassive の両方が true の要求で、サインイン済みの利用者をサインアウトさせず、画面を出さず、エラーの応答で断る",
                    "**両方が true なら、IdP は（IsPassive を守れないかぎり）認証し直してはならない。** 画面を出して認証し直す ForceAuthn の再認証はできず、"
                    + "**前のセッションに頼って Success を返すこともできない**（ForceAuthn の MUST）ので、**エラーの応答（Responder）で断り、Assertion を入れない**（#536 で決めた）。"
                    + "**#535 では、再認証を見送って Success を返していた**（観測していた）。",
                    "SAML Core 3.4.1 / #535 / #536");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。既定のテスト利用者でサインイン済み）");

                r.Step("(1) ForceAuthn=\"true\" IsPassive=\"true\" の要求は、SP へエラーの応答を返す（サインアウトして同じ口へ戻さない）");

                Outcome passive = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" "));

                r.Verify("(1) SP へ応答を返す（画面を出さない）", passive.Response != null,
                    "返す", passive.Describe());
                r.VerifyEqual("(1) StatusCode", Saml2.StatusResponder, passive.StatusCode);
                r.VerifyEqual("(1) 2 段目の StatusCode（OpenTouryo#794・#539）", Saml2.StatusNoPassive, passive.SecondLevelStatusCode);
                r.Verify("(1) Assertion を入れない", passive.Response != null && !passive.Response.HasAssertion,
                    "入れない", passive.Describe());

                r.Step("(2) サインインしたまま（対照の要求が Success）");

                Outcome control = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint));
                r.VerifyEqual("(2) StatusCode", Saml2.StatusSuccess, control.StatusCode);

                r.Done();
            }
        }

        /// <summary>ForceAuthn="true" の要求の XML（RT-535）</summary>
        /// <param name="issuer">Issuer</param>
        /// <param name="destination">Destination</param>
        /// <returns>XML</returns>
        private static string ForceAuthnRequest(string issuer, string destination)
        {
            return IdpRequestRulesTests.Request(issuer, destination)
                .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest ForceAuthn=\"true\" ");
        }

        #endregion

        #region RT-536

        /// <summary>RT-536.1 未サインインで来た IsPassive="true" の Redirect の要求には、サインインの画面へ送らず、エラーの応答を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53601_未サインインのIsPassiveのRedirectの要求にはエラーの応答を返す(string targetKey)
        {
            using (IdPClient owner = await this.SignedInClientAsync(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-536.1",
                    "SAML2 の IdP の役は、未サインインで来た IsPassive=\"true\" の Redirect の要求に、サインインの画面へ送らず、エラーの応答（Responder）を返す",
                    "**IsPassive=\"true\" なら、IdP もブラウザも、画面を出して利用者とやり取りしてはならない。** 画面を出さずに認証できないなら、エラーの応答を返す。"
                    + "**状態コードは Responder、2 段目は NoPassive**（#536 では Open棟梁 の部品が書けず Responder だけだった。OpenTouryo#794 の後、#539 で足した）。"
                    + "**以前はサインインの画面へ送っていた。** IsPassive でない要求は、今までどおりサインインへ送る。",
                    "SAML Core 3.4.1 / SAML Core 3.4.1.4 / SAML Core 3.2.2.2 / #536");

                string keyed = "http://" + Flows.Registration(owner, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(owner);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る。サインインしていないブラウザ）");

                r.Step("(1) 対照：IsPassive でない要求は、サインインの画面へ送る");

                Outcome control = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint));
                r.Verify("(1) サインインの画面へ送る", control.Response == null && control.Location.Contains("/Account/Login"),
                    "/Account/Login へ", control.Describe());

                r.Step("(2) IsPassive=\"true\" の要求は、サインインの画面へ送らず、SP へエラーの応答を返す");

                string requestId = Saml2.NewId();
                string xml = Saml2.BuildAuthnRequest(requestId, keyed, Saml2.FormatUnspecified, Saml2.BindingPost, destination: endpoint)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" ");
                Outcome passive = await IdpRequestRulesTests.SendSignedAsync(client, xml);

                r.Verify("(2) サインインの画面へ送らない", !(passive.Location ?? "").Contains("/Account/Login"),
                    "送らない", passive.Describe());
                r.Verify("(2) SP へ応答を返す", passive.Response != null, "返す", passive.Describe());
                r.VerifyEqual("(2) StatusCode", Saml2.StatusResponder, passive.StatusCode);
                r.VerifyEqual("(2) 2 段目の StatusCode（OpenTouryo#794・#539）", Saml2.StatusNoPassive, passive.SecondLevelStatusCode);
                r.Verify("(2) Assertion を入れない", passive.Response != null && !passive.Response.HasAssertion, "入れない", passive.Describe());
                r.VerifyEqual("(2) InResponseTo（要求の ID）", requestId, (passive.Response == null) ? "" : passive.Response.InResponseTo);

                r.Done();
            }
        }

        /// <summary>RT-536.2 SP のサイトからの POST（認証 Cookie が付かない）の IsPassive="true" の要求は、続きの口で、未サインインならエラーの応答を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53602_認証Cookieの付かないPOSTのIsPassiveの要求は続きの口で判断する(string targetKey)
        {
            using (IdPClient owner = await this.SignedInClientAsync(targetKey))
            using (IdPClient client = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-536.2",
                    "SAML2 の IdP の役は、POST の IsPassive=\"true\" の要求を、未サインインと決めずに続きの口へ送り、続きの口で未サインインなら、エラーの応答（Responder）を返す",
                    "**SP のサイトからの POST には認証 Cookie が付かない**ので、POST の口ではサインイン済みかが分からない（#456）。**断らずに預けて続きの口（GET）へ送る**（画面は出さない）。サインイン済みのブラウザなら、続きの口で Success を返す。"
                    + "**続きの口で未サインインなら、サインインの画面へ送らず、エラーの応答を返す。** 預けた要求は 1 回だけ使う（#448）。",
                    "SAML Core 3.4.1 / SAML Core 3.4.1.4 / #536 / #456");

                string keyed = "http://" + Flows.Registration(owner, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(owner);

                r.Target("POST /saml2request（TestClient。SP の鍵で署名して HTTP-POST Binding で送る。サインインしていないブラウザ）→ 続きの口");

                r.Step("(1) POST の IsPassive の要求は、続きの口へ送る（ここでは断らない）");

                HttpResponseMessage posted;

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(owner, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    posted = await IdpRequestRulesTests.PostAsync(client, Saml2XmlSigner.SignRequest(
                        IdpRequestRulesTests.Request(keyed, endpoint).Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" "), cert));
                }

                string resume = (posted.Headers.Location == null) ? "" : posted.Headers.Location.OriginalString;

                r.Verify("(1) 続きの口（saml2_resume）へ送る", resume.Contains("saml2_resume=1"),
                    "続きの口へ", string.IsNullOrEmpty(resume) ? "**移らない**（HTTP " + (int)posted.StatusCode + "）" : resume.Split('?')[0]);

                r.Step("(2) 続きの口は、未サインインなので、サインインの画面へ送らず、SP へエラーの応答を返す");

                Outcome passive = await IdpRequestRulesTests.ReadAsync(await client.GetAsync(resume));

                r.Verify("(2) サインインの画面へ送らない", !(passive.Location ?? "").Contains("/Account/Login"),
                    "送らない", passive.Describe());
                r.VerifyEqual("(2) StatusCode", Saml2.StatusResponder, passive.StatusCode);
                r.VerifyEqual("(2) 2 段目の StatusCode（OpenTouryo#794・#539）", Saml2.StatusNoPassive, passive.SecondLevelStatusCode);
                r.Verify("(2) Assertion を入れない", passive.Response != null && !passive.Response.HasAssertion, "入れない", passive.Describe());

                r.Step("(3) 預けた要求は 1 回だけ使う（もう一度続きの口へ行っても、応答を返さない）");

                Outcome again = await IdpRequestRulesTests.ReadAsync(await client.GetAsync(resume));

                r.Verify("(3) SP へ応答を返さない", again.Response == null, "返さない", again.Describe());

                r.Step("(4) その POST の応答が書いた Cookie をすべて持つ、サインイン済みのブラウザの続きの口は、Success を返す（POST の口で未サインインと決めていない）");

                HttpResponseMessage postedAgain;

                using (X509Certificate2 cert = JwsSigner.LoadCertificate(owner, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
                {
                    postedAgain = await IdpRequestRulesTests.PostAsync(client, Saml2XmlSigner.SignRequest(
                        IdpRequestRulesTests.Request(keyed, endpoint).Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" "), cert));
                }

                string resumeAgain = (postedAgain.Headers.Location == null) ? "" : postedAgain.Headers.Location.OriginalString;
                owner.CopyCookiesFrom(client);

                Outcome signedIn = await IdpRequestRulesTests.ReadAsync(await owner.GetAsync(resumeAgain));

                r.VerifyEqual("(4) StatusCode", Saml2.StatusSuccess, signedIn.StatusCode);
                r.Verify("(4) Assertion を返す", signedIn.Response != null && signedIn.Response.HasAssertion, "返す", signedIn.Describe());

                r.Done();
            }
        }

        /// <summary>RT-536.3 サインイン済みなら IsPassive="true" の要求に今までどおり応答し、未サインインで ForceAuthn も付いた要求には、印を残さずにエラーの応答を返す</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(AllTargets))]
        public async Task RT53603_サインイン済みならIsPassiveの要求に応答する(string targetKey)
        {
            using (IdPClient client = await this.SignedInClientAsync(targetKey))
            using (IdPClient anon = this.Client(targetKey))
            {
                TestReport r = this.Report("RT-536.3",
                    "SAML2 の IdP の役は、サインイン済みなら IsPassive=\"true\" の要求に今までどおり Success を返し、未サインインで ForceAuthn も付いた要求には、再認証の印を残さずにエラーの応答を返す",
                    "**サインイン済みなら、画面を出さずに応答できる**（今のセッションで認証できる）。"
                    + "**未サインインで ForceAuthn も付いた要求は、サインインへ送らないので、ForceAuthn の印（#535）を残さない**（残すと、後のサインインで別の流れに効きうる）。",
                    "SAML Core 3.4.1 / #536 / #535");

                string keyed = "http://" + Flows.Registration(client, KnownClients.TestClient).ClientId;
                string endpoint = Saml2.RequestEndpointOf(client);

                r.Target("GET /saml2request（TestClient。SP の鍵で署名して Redirect Binding で送る）");

                r.Step("(1) サインイン済みの IsPassive=\"true\" の要求は、Success");

                Outcome signedIn = await IdpRequestRulesTests.SendSignedAsync(client, IdpRequestRulesTests.Request(keyed, endpoint)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" "));

                r.VerifyEqual("(1) StatusCode", Saml2.StatusSuccess, signedIn.StatusCode);
                r.Verify("(1) Assertion を返す", signedIn.Response != null && signedIn.Response.HasAssertion, "返す", signedIn.Describe());

                r.Step("(2) 未サインインで、ForceAuthn と IsPassive の両方が付いた要求は、エラーの応答を返し、再認証の印を残さない");

                Outcome both = await IdpRequestRulesTests.SendSignedAsync(anon, IdpRequestRulesTests.ForceAuthnRequest(keyed, endpoint)
                    .Replace("<samlp:AuthnRequest ", "<samlp:AuthnRequest IsPassive=\"true\" "));
                bool marked = anon.CookieNames.Any(n => n.EndsWith("re_auth_at", StringComparison.Ordinal));

                r.VerifyEqual("(2) StatusCode", Saml2.StatusResponder, both.StatusCode);
                r.VerifyEqual("(2) 2 段目の StatusCode（OpenTouryo#794・#539）", Saml2.StatusNoPassive, both.SecondLevelStatusCode);
                r.Verify("(2) 再認証の印（re_auth_at）を残さない", !marked, "残さない", marked ? "**残した**" : "残さない");

                r.Done();
            }
        }

        #endregion

        #region 補助

        /// <summary>要求の XML（応答は POST Binding で受ける）</summary>
        /// <param name="issuer">Issuer</param>
        /// <param name="destination">Destination</param>
        /// <returns>XML</returns>
        private static string Request(string issuer, string destination)
        {
            return Saml2.BuildAuthnRequest(Saml2.NewId(), issuer, Saml2.FormatUnspecified, Saml2.BindingPost, destination: destination);
        }

        /// <summary>要求を HTTP-POST Binding で送る</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="xml">要求の XML（署名は呼び出し側で）</param>
        /// <returns>応答</returns>
        private static Task<HttpResponseMessage> PostAsync(IdPClient client, string xml)
        {
            return client.PostFormAsync("/saml2request", new Dictionary<string, string>() { { "SAMLRequest", Saml2.ToPostValue(xml) } });
        }

        /// <summary>要求を SP の鍵で署名し、Redirect Binding で送って、結果を読む</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="xml">要求の XML</param>
        /// <returns>結果</returns>
        private static async Task<Outcome> SendSignedAsync(IdPClient client, string xml)
        {
            return await IdpRequestRulesTests.ReadAsync(await client.GetAsync("/saml2request?" + Saml2.SignedRequestQuery(client, xml)));
        }

        /// <summary>Signature の値の 1 文字を替える</summary>
        /// <param name="query">署名したクエリ</param>
        /// <returns>壊したクエリ</returns>
        private static string BreakSignature(string query)
        {
            // QueryValue は符号化を戻した値を返し、ReplaceQueryValue は値を符号化して入れる。
            string sig = Saml2.QueryValue(query, "Signature");
            char c = (sig[10] == 'A') ? 'B' : 'A';
            string broken = sig.Substring(0, 10) + c + sig.Substring(11);

            return Saml2.ReplaceQueryValue(query, "Signature", broken);
        }

        /// <summary>応答を読む</summary>
        /// <param name="res">応答</param>
        /// <returns>結果</returns>
        private static async Task<Outcome> ReadAsync(HttpResponseMessage res)
        {
            string body = await res.Content.ReadAsStringAsync();
            Dictionary<string, string> hidden = Html.HiddenInputs(body);
            Outcome o = new Outcome()
            {
                Status = (int)res.StatusCode,
                Location = (res.Headers.Location == null) ? ""
                    : (res.Headers.Location.IsAbsoluteUri ? res.Headers.Location.AbsolutePath : res.Headers.Location.OriginalString.Split('?')[0]),
                ErrorScreen = WebUtility.HtmlDecode(body).Contains(IdpRequestRulesTests.ErrorScreen)
            };

            if (hidden.ContainsKey("SAMLResponse") && !string.IsNullOrEmpty(hidden["SAMLResponse"]))
            {
                o.Response = Saml2.ReadResponse(Saml2.FromPostValue(hidden["SAMLResponse"]));
            }

            return o;
        }

        /// <summary>StatusCode を確かめる（SP へ応答を返し、HTTP のエラーの状態コードを使わない）</summary>
        /// <param name="r">TestReport</param>
        /// <param name="step">段</param>
        /// <param name="res">応答</param>
        /// <param name="expected">期待する StatusCode</param>
        /// <returns>Task</returns>
        private static async Task VerifyStatusAsync(TestReport r, string step, HttpResponseMessage res, string expected)
        {
            Outcome o = await IdpRequestRulesTests.ReadAsync(res);

            r.Verify(step + " HTTP のエラーの状態コードで示さない", o.Status < 400, "400 未満", "HTTP " + o.Status);
            r.VerifyEqual(step + " StatusCode", expected, o.StatusCode);

            if (expected != Saml2.StatusSuccess)
            {
                r.Verify(step + " Assertion を入れない", o.Response == null || !o.Response.HasAssertion,
                    "入れない", (o.Response != null && o.Response.HasAssertion) ? "**入れている**" : "入れない");
            }
        }

        /// <summary>要求を捨て、SP へ応答を返さず、エラー画面にすることを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="step">段</param>
        /// <param name="res">応答</param>
        /// <returns>Task</returns>
        private static async Task VerifyDiscardedAsync(TestReport r, string step, HttpResponseMessage res)
        {
            Outcome o = await IdpRequestRulesTests.ReadAsync(res);

            r.Verify(step + " HTTP のエラーの状態コードで示さない", o.Status < 400, "400 未満", "HTTP " + o.Status);
            r.Verify(step + " SP へ応答を返さない（捨てる）", o.Response == null,
                "返さない", (o.Response == null) ? "返さない" : "**返している**（" + o.StatusCode + "）");
            r.Verify(step + " エラー画面が開く", o.ErrorScreen,
                "エラー画面", o.ErrorScreen ? "エラー画面" : "**別の画面**（" + o.Describe() + "）");
        }

        /// <summary>bearer の SubjectConfirmationData の InResponseTo</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>値（無ければ「（無い）」）</returns>
        private static string SubjectConfirmationInResponseTo(string responseXml)
        {
            XmlDocument doc = IdpRequestRulesTests.LoadXml(responseXml);
            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("saml", "urn:oasis:names:tc:SAML:2.0:assertion");

            XmlElement scd = doc.SelectSingleNode(
                "//saml:Assertion/saml:Subject/saml:SubjectConfirmation[@Method='urn:oasis:names:tc:SAML:2.0:cm:bearer']/saml:SubjectConfirmationData",
                ns) as XmlElement;

            return (scd == null || !scd.HasAttribute("InResponseTo")) ? "（無い）" : scd.GetAttribute("InResponseTo");
        }

        /// <summary>XML を読む（DTD は受けない）</summary>
        /// <param name="xml">XML</param>
        /// <returns>XmlDocument</returns>
        private static XmlDocument LoadXml(string xml)
        {
            XmlDocument doc = new XmlDocument() { XmlResolver = null };

            using (XmlReader reader = XmlReader.Create(new System.IO.StringReader(xml),
                new XmlReaderSettings() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                doc.Load(reader);
            }

            return doc;
        }

        /// <summary>DEFLATE（生。zlib のヘッダを付けない）</summary>
        /// <param name="xml">XML</param>
        /// <returns>圧縮した値</returns>
        private static byte[] Deflate(string xml)
        {
            using (System.IO.MemoryStream ms = new System.IO.MemoryStream())
            {
                using (System.IO.Compression.DeflateStream ds = new System.IO.Compression.DeflateStream(
                    ms, System.IO.Compression.CompressionLevel.Optimal, true))
                {
                    byte[] b = Encoding.UTF8.GetBytes(xml);
                    ds.Write(b, 0, b.Length);
                }

                return ms.ToArray();
            }
        }

        /// <summary>要求の結果</summary>
        private sealed class Outcome
        {
            /// <summary>HTTP の状態コード</summary>
            public int Status { get; set; }

            /// <summary>リダイレクトの先（パスまで）</summary>
            public string Location { get; set; }

            /// <summary>エラー画面か</summary>
            public bool ErrorScreen { get; set; }

            /// <summary>SP へ返す応答（無ければ null）</summary>
            public Saml2Response Response { get; set; }

            /// <summary>StatusCode（応答が無ければ空）</summary>
            public string StatusCode
            {
                get { return (this.Response == null) ? "" : this.Response.StatusCode; }
            }

            /// <summary>2 段目の StatusCode（応答か 2 段目が無ければ空。#539）</summary>
            public string SecondLevelStatusCode
            {
                get { return (this.Response == null) ? "" : (this.Response.SecondLevelStatusCode ?? ""); }
            }

            /// <summary>報告に書く要約（値は伏せる）</summary>
            /// <returns>要約</returns>
            public string Describe()
            {
                if (this.Response != null)
                {
                    return "HTTP " + this.Status + " / 応答 " + this.Response.StatusCode
                        + (this.Response.HasAssertion ? "（Assertion あり。NameID の形式 " + this.Response.NameIdFormat + "）" : "（Assertion なし）");
                }

                if (!string.IsNullOrEmpty(this.Location))
                {
                    return "HTTP " + this.Status + " / " + this.Location + " へ送る";
                }

                return "HTTP " + this.Status + (this.ErrorScreen ? " / エラー画面" : " / 応答なし");
            }
        }

        #endregion
    }
}
