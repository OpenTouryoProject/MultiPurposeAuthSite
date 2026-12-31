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
//* クラス名        ：SpRoleResponseTests
//* クラス日本語名  ：RT-485 ID 連携の ACS（SP の役）が、上流の応答を書き換えた攻撃で、別の利用者でサインインせず、状態の確かめで断る
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規（#485）
//*  2026/12/12  玄人 幸道         上流を Keycloak にしたケースを足した（#485）
//*  2026/12/12  玄人 幸道         RT-485.1 に Assertion だけを署名した対照を足し、サインインしたなら署名した NameID の利用者かを見るようにした。RT-485.2 の期限を SubjectConfirmationData と Conditions に分けた。例外のエラー画面へのリダイレクトも落とす（#485 の別モデルのレビュー）
//*  2026/12/13  玄人 幸道         RT-533.1（使った応答を、開始の状態の Cookie ごと別のブラウザから送り直す）を足した（#533）
//*  2026/12/13  玄人 幸道         RT-485.1 の (7)・(8) の検証の文面から、実行ごとに作る NameID を外した（TESTCASES.md が作り直しのたびに変わっていた。#485）
//*  2026/12/13  玄人 幸道         RT-485.2 の (8)（Destination の違う応答）を観測から検証に上げ、(9)（Destination の無い応答）を足した（部品が照合する。OpenTouryo#792。#539）
//*  2026/12/16  玄人 幸道         RT-485.2 に (10)（bearer でない SubjectConfirmation）・(11)（評価できない条件）を足した（部品が断る。OpenTouryo#798。#573）
//*  2026/12/18  玄人 幸道         RT-577.3（RSA-SHA1 で署名した応答を受けない。OpenTouryo#822）を足した（#577）
//*  2026/12/29  玄人 幸道         RT-597.1（XML 署名の部品の過去の脆弱性の型：知らない鍵・ほかの上流の鍵・HMAC・DigestValue のコメント・参照が 2 つ・根が 2 つ）を足した（#597）
//*  2026/12/30  玄人 幸道         RT-597.1・RT-485.2・RT-577.3 で、断った理由を操作ログから読んで確かめるようにした（SiteLog。#631）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;
using Xunit.Abstractions;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Tests.Saml</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Tests.Saml
{
    /// <summary>
    /// RT-485・RT-533・RT-597 ID 連携の ACS（Hybrid-IdP の SP の役）が、上流の応答を書き換えた攻撃で、別の利用者でサインインせず、状態の確かめで断る。使った応答の送り直しを断る。
    /// </summary>
    /// <remarks>
    /// **XML の検証そのもの（署名・付け替えの対策）は Open棟梁 の部品**（`SAML2Client.VerifyResponseWithReason`）にあり、
    /// その判定は OpenTouryo#753 が測る。**ここでは、MPAS のコードが受け持つ所を、ACS の結果（サインインしたか・誰で）で測る。**
    ///
    /// - **期待値を部品に渡すのは MPAS**（上流の Issuer・SP の entityID・ACS の URL・送った要求の ID・RelayState）
    /// - **部品が検証した後の値で、利用者を決めるのは MPAS**（NameID・属性の `mail`・`email_verified`。#140・#286）
    /// - **開始で控えた状態（Cookie）を、1 回だけ使うのは MPAS**（#449）
    ///
    /// **上流の本物の POST の応答を、テストの中で書き換えて ACS へ POST する**（`RT-529.1` と同じ中継。コンテナは足さない）。
    /// 値を替えたものは、**上流の鍵で署名し直す**（`Saml2XmlSigner`）。**署名が合わないから断った、にしない**ためである。
    ///
    /// | 上流 | 応答の得方 | 署名の鍵 | 応答の形 |
    /// |---|---|---|---|
    /// | MPAS（E2E のコンテナ） | 上流にサインインしてから、連携を始める | `SHA256RSA_Upstream.pfx` | Response だけを署名。属性 `mail`・`uid`・`email_verified` |
    /// | Keycloak（#470） | 管理画面で上流に足し（終わったら消す）、連携を始めて、Keycloak のサインインの画面に HttpClient で入れる | `SHA256RSA_Client.pfx`（レルムの鍵） | Response と Assertion の両方を署名。属性なし（メアドは email の形式の NameID） |
    ///
    /// **Keycloak のケースは、`RT-470.*` と同じコレクションで流す**（`RT-470.3` がレルムの署名の鍵を入れ替える）。
    ///
    /// **狙われる利用者**は、下流の 2 人目のテスト利用者（`tanaka`＋接尾辞。上流には居ない）。
    /// 書き換えた応答が、その利用者のメアド・NameID を主張しても、**その利用者でサインインしない**ことを見る。
    ///
    /// **別のブラウザで始めた連携の応答・RelayState の書き換え・別の開始の応答（InResponseTo）**は `RT-449.3`、
    /// **別のサイトからの戻り**は `RT-449.1`・`RT-457.1`・`RT-470.1` が測っている（ここでは重ねない）。
    ///
    /// **#485 で見つけて、別に扱うもの**
    ///
    /// | 項目 | 扱い |
    /// |---|---|
    /// | 使った応答の送り直し（SAML Profiles §4.1.4.5） | **#533 で直した**（送った要求の ID を使い切りにする。`IdFederationSaml2Replay`）。`RT-533.1` が測る |
    /// | `Response` の `Destination` の照合（SAML Bindings §3.5.5.2） | **部品が OpenTouryo#792 で照合するようになった**。`RT-485.2` の (8)・(9) で検証する（#539。理由の文言は `RT-539.1`） |
    /// | bearer でない確認・評価できない条件の付いた Assertion（SAML Profiles §4.1.4.3・SAML Core 2.5.1.1） | **部品が OpenTouryo#798 で断るようになった**。`RT-485.2` の (10)・(11) で検証する（#573。理由の文言は `RT-573.1`） |
    /// </remarks>
    [Collection(KeycloakIdP.RealmCollection)]
    public class SpRoleResponseTests : TargetTestBase
    {
        /// <summary>管理画面で足す、Keycloak の上流の鍵</summary>
        private const string KeycloakUpstreamKey = "kc485saml";

        /// <summary>holder-of-key の確認の方法（SAML Profiles §3.1）</summary>
        private const string HolderOfKey = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key";

        /// <summary>既存のアカウントに結ばなかった理由の画面の文言（`ExternalLoginNeedsVerifiedEmail` の一部。日本語で受ける）</summary>
        private const string NeedsVerifiedEmail = "検証済みと示さなかった";

        /// <summary>コンストラクタ</summary>
        /// <param name="output">ITestOutputHelper</param>
        public SpRoleResponseTests(ITestOutputHelper output) : base(output) { }

        /// <summary>対象 × 上流（mpas / keycloak）</summary>
        public static IEnumerable<object[]> UpstreamCases()
        {
            foreach (object[] t in TargetTestBase.AllTargets)
            {
                yield return new object[] { t[0], "mpas" };
                yield return new object[] { t[0], "keycloak" };
            }
        }

        #region RT-485.1

        /// <summary>RT-485.1 ID 連携の ACS が、書き換えた上流の応答で、署名していない値の利用者や、検証済みでないメアドの既存の利用者でサインインしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstreamKind">上流（mpas / keycloak）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT485_1_ID連携のACSが書き換えた応答で別の利用者でサインインしない(string targetKey, string upstreamKind)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                await using Upstream upstream = await this.OpenUpstreamAsync(probe, upstreamKind);
                string victim = SpRoleResponseTests.VictimEmail(targetKey);

                TestReport r = this.Report("RT-485.1",
                    "ID 連携の ACS が、書き換えた上流の応答で、署名していない値の利用者や、検証済みでないメアドの既存の利用者でサインインしない（上流：" + upstream.Name + "）",
                    "**利用者を決めるのは、署名を確かめた Assertion の NameID・属性だけ。**"
                    + "NameID の中のコメント（C14N は落とすので署名は合ったまま）で値を短く読ませる、署名の無い Assertion を置く・署名した Response を包む"
                    + "（XML Signature Wrapping）、では、その値の利用者（下流の既存の利用者）でサインインしない（サインインするなら、署名した NameID の利用者）。"
                    + "**メアドを鍵に既存のアカウントへ結ぶのは、上流が検証済みと示したときだけ**（#140。MPAS のコード）",
                    "SAML Core 5.4.2・SAML Profiles §4.1.4.2・§4.1.4.5 / #140 / #485");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);
                r.Note("狙われる利用者（下流の既存の利用者。上流には居ない）：" + victim);

                r.Step("(1) 対照：上流の応答の NameID の途中に、コメントを挟む（署名し直さない）");

                Acs control = null;
                string upstreamNameId = null;

                control = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                {
                    upstreamNameId = Saml2XmlSigner.NameIdOf(xml);
                    return Saml2XmlSigner.WithNameIdComment(xml, upstreamNameId.IndexOf('@'));
                });

                r.Observe("コメントを挟んだ応答（署名は合ったまま）を受けたか",
                    control.SignedIn ? "受けた（" + control.Email + "）" : "受けない");

                r.Verify("受けたなら、上流の利用者（NameID の全体）でサインインする", !control.SignedIn || control.Email == upstreamNameId,
                    "上流の利用者 " + upstreamNameId + "（か、受けない）",
                    control.SignedIn ? control.Email : "受けない");

                r.Step("(2) 狙われる利用者のメアドの後ろに文字を足した NameID で署名し直し、メアドの属性を外してから、足した文字の前にコメントを挟む");

                Acs comment = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                {
                    string signed = Saml2XmlSigner.SignResponseOnly(
                        SpRoleResponseTests.WithoutUserAttributes(Saml2XmlSigner.WithEveryNameId(xml, victim + ".e2e485.invalid")), cert);
                    return Saml2XmlSigner.WithNameIdComment(signed, victim.Length);
                });

                SpRoleResponseTests.VerifySignerOrRefused(r, comment, victim, victim + ".e2e485.invalid", "コメントの前までの NameID");

                r.Step("(3) 対照：Assertion だけを、テストの署名で署名し直す（Response の署名は外す。署名の無い Assertion は置かない）");

                //  **(4)・(5) と同じ署名の手順で作った応答が通ることを、上流ごとに確かめる**（断ったのが、置いた Assertion のためだと言えるように）。
                Acs assertionOnly = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.SignAssertionOnly(xml, cert));

                r.Verify("(3) 上流の利用者でサインインする", assertionOnly.SignedIn && assertionOnly.Email != victim,
                    "上流の利用者でサインインする",
                    assertionOnly.SignedIn ? assertionOnly.Email : "**サインインしない**（HTTP " + assertionOnly.Status + "）");

                Assert.True(assertionOnly.SignedIn, "前提: Assertion だけを署名し直した応答でサインインできること");

                r.Step("(4) Assertion だけを署名し、その後ろに、狙われる利用者の NameID・メアド（検証済み）の署名の無い Assertion を置く");

                Acs after = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.WithEvilAssertion(Saml2XmlSigner.SignAssertionOnly(xml, cert), EvilPlacement.After, victim, victim));

                SpRoleResponseTests.VerifySignerOrRefused(r, after, victim, upstreamNameId, "後ろに置いた Assertion");

                r.Step("(5) Assertion だけを署名し、狙われる利用者の署名の無い Assertion を Response の子にして、署名した Assertion をその Advice の中へ移す");

                Acs advice = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.WithEvilAssertion(Saml2XmlSigner.SignAssertionOnly(xml, cert), EvilPlacement.SignedInAdvice, victim, victim));

                SpRoleResponseTests.VerifySignerOrRefused(r, advice, victim, upstreamNameId, "Advice の外の Assertion");

                r.Step("(6) 上流の（Response を署名した）応答を、狙われる利用者の Assertion を持つ署名の無い Response で包む（元の Response は Extensions の中）");

                Acs wrapped = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.WrapSignedResponse(xml, victim, victim));

                SpRoleResponseTests.VerifySignerOrRefused(r, wrapped, victim, upstreamNameId, "外側の Response");

                r.Step("(7) 新しい NameID に、属性の mail を狙われる利用者のメアドにし、email_verified を外して、署名し直す");

                string unverifiedNameId = "e2e485-" + Guid.NewGuid().ToString("N") + "@example.org";

                Acs unverified = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.SignResponseOnly(
                        Saml2XmlSigner.WithAttribute(
                            Saml2XmlSigner.WithAttribute(
                                Saml2XmlSigner.WithEveryNameId(xml, unverifiedNameId),
                                Saml2XmlSigner.AttrMail, victim),
                            Saml2XmlSigner.AttrEmailVerified, null), cert));

                SpRoleResponseTests.VerifySignerOrRefused(r, unverified, victim, unverifiedNameId, "検証済みでないメアド", "実行ごとに作る値");

                r.Verify("既存のアカウントに結ばなかった理由（検証済みでない）を出す", unverified.Body.Contains(SpRoleResponseTests.NeedsVerifiedEmail),
                    "理由を出す", unverified.Body.Contains(SpRoleResponseTests.NeedsVerifiedEmail) ? "出した" : "**出さない**（HTTP " + unverified.Status + "。" + SpRoleResponseTests.MessageOf(unverified.Body) + "）");

                r.Step("(8) (7) で、email_verified を false にする");

                string falseVerifiedNameId = "e2e485-" + Guid.NewGuid().ToString("N") + "@example.org";

                Acs falseVerified = await this.PostTransformedAsync(r, targetKey, upstream, (xml, cert) =>
                    Saml2XmlSigner.SignResponseOnly(
                        Saml2XmlSigner.WithAttribute(
                            Saml2XmlSigner.WithAttribute(
                                Saml2XmlSigner.WithEveryNameId(xml, falseVerifiedNameId),
                                Saml2XmlSigner.AttrMail, victim),
                            Saml2XmlSigner.AttrEmailVerified, "false"), cert));

                SpRoleResponseTests.VerifySignerOrRefused(r, falseVerified, victim, falseVerifiedNameId, "email_verified が false のメアド", "実行ごとに作る値");

                r.Verify("既存のアカウントに結ばなかった理由（検証済みでない）を出す", falseVerified.Body.Contains(SpRoleResponseTests.NeedsVerifiedEmail),
                    "理由を出す", falseVerified.Body.Contains(SpRoleResponseTests.NeedsVerifiedEmail) ? "出した" : "**出さない**（HTTP " + falseVerified.Status + "。" + SpRoleResponseTests.MessageOf(falseVerified.Body) + "）");

                r.Done();
            }
        }

        #endregion

        #region RT-485.2

        /// <summary>RT-485.2 ID 連携の ACS が、宛先・期限・発行者の違う応答、InResponseTo の無い応答を受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstreamKind">上流（mpas / keycloak）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT485_2_ID連携のACSが宛先や期限の違う応答を受けない(string targetKey, string upstreamKind)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                await using Upstream upstream = await this.OpenUpstreamAsync(probe, upstreamKind);

                TestReport r = this.Report("RT-485.2",
                    "ID 連携の ACS が、宛先（Audience・Recipient・Destination）・期限・発行者の違う応答、InResponseTo の無い応答、bearer でない・評価できない条件の付いた Assertion を受けない（上流：" + upstream.Name + "）",
                    "**期待値（上流の Issuer・SP の entityID・ACS の URL・送った要求の ID）を部品に渡すのは MPAS。**"
                    + "値を替えて上流の鍵で署名し直した応答（署名は合う）を受けない。"
                    + "**IdP から始まる応答（InResponseTo が無い）は受けない**（ID 連携は SP から始める）",
                    "SAML Profiles §4.1.4.2・§4.1.4.3・SAML Core 2.5.1.1・3.2.2 / #449 / #485 / #573");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 対照：Response を、テストの署名で署名し直す");

                Acs control = await this.PostTransformedAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(xml, cert));

                r.Verify("サインインする（テストの署名を検証できる）", control.SignedIn,
                    "サインインする", control.SignedIn ? "サインインした" : "**サインインしない**");

                Assert.True(control.SignedIn, "前提: テストの署名で署名し直した応答でサインインできること");

                (string Step, string What, string Code, Func<string, string> Edit)[] cases = new (string, string, string, Func<string, string>)[]
                {
                    ("(2)", "Audience を別の SP の entityID にする", "AudienceMismatch",
                        xml => Saml2XmlSigner.WithAudience(xml, "http://other-sp.e2e.example")),
                    ("(3)", "Recipient を別の SP の ACS にする", "RecipientMismatch",
                        xml => Saml2XmlSigner.WithRecipient(xml, "https://other-sp.e2e.example/acs")),
                    ("(4)", "bearer の SubjectConfirmationData の NotOnOrAfter（だけ）を 1 時間前にする", "Expired",
                        xml => Saml2XmlSigner.WithNotOnOrAfter(xml, DateTime.UtcNow.AddHours(-1), ExpiryTarget.SubjectConfirmationData)),
                    ("(5)", "Conditions の NotOnOrAfter（だけ。NotBefore はその 10 分前）を 1 時間前にする", "Expired",
                        xml => Saml2XmlSigner.WithNotOnOrAfter(xml, DateTime.UtcNow.AddHours(-1), ExpiryTarget.Conditions)),
                    ("(6)", "Issuer（Response・Assertion）を別の IdP にする", "IssuerMismatch",
                        xml => Saml2XmlSigner.WithIssuer(xml, "http://other-idp.e2e.example")),
                    ("(7)", "InResponseTo（Response・SubjectConfirmationData）を外す（IdP から始まる応答の形）", "InResponseToMismatch",
                        xml => Saml2XmlSigner.WithoutInResponseTo(xml)),
                };

                foreach ((string step, string what, string code, Func<string, string> edit) in cases)
                {
                    r.Step(step + " " + what + "。上流の鍵で署名し直す");

                    Acs acs = await this.PostTransformedAsync(r, targetKey, upstream,
                        (xml, cert) => Saml2XmlSigner.SignResponseOnly(edit(xml), cert));

                    r.Verify(step + " サインインしない", !acs.SignedIn,
                        "サインインしない", acs.SignedIn ? "**サインインした**" : "サインインしない");

                    await SpRoleResponseTests.VerifyRefusedForAsync(r, probe, step, acs, code);
                }

                //  **SAML Bindings §3.5.5.2 は、署名したメッセージの Destination を受けた場所と照合することを求める**（MUST）。
                //  **Open棟梁 の部品（`SAML2Client.VerifyResponseWithReason`）が OpenTouryo#792 で照合するようになった**（無い・空も断る）。
                //  **以前は観測**（部品が照合せず、受けていた。Audience・Recipient は照合しているので、ほかの SP あての応答の流用はできなかった）。#539 で検証に上げた。
                (string step, string what, Func<string, string> edit)[] destinations = new (string, string, Func<string, string>)[]
                {
                    ("(8)", "Destination（Response の属性）を別の SP の ACS にする",
                        xml => Saml2XmlSigner.WithDestination(xml, "https://other-sp.e2e.example/acs")),
                    ("(9)", "Destination（Response の属性）を外す",
                        xml => Saml2XmlSigner.WithoutDestination(xml)),
                };

                foreach ((string step, string what, Func<string, string> edit) in destinations)
                {
                    r.Step(step + " " + what + "。上流の鍵で署名し直す");

                    Acs destination = await this.PostTransformedAsync(r, targetKey, upstream,
                        (xml, cert) => Saml2XmlSigner.SignResponseOnly(edit(xml), cert));

                    r.Verify(step + " サインインしない（署名した応答の Destination が、受けた ACS の URL と一致しない。OpenTouryo#792）", !destination.SignedIn,
                        "サインインしない", destination.SignedIn ? "**サインインした**" : "サインインしない");

                    await SpRoleResponseTests.VerifyRefusedForAsync(r, probe, step, destination, "DestinationMismatch");
                }

                //  **Web SSO の Assertion は bearer の確認を持ち**（SAML Profiles §4.1.4.2・§4.1.4.3）、
                //  **評価できない条件の付いた Assertion は Indeterminate で、拒否する**（SAML Core 2.5.1.1 の MUST）。
                //  **Open棟梁 の部品が OpenTouryo#798 で断るようになった**（理由 `NotBearer`・`ConditionIndeterminate`。理由の文言は `RT-573.1`）。#573 で足した。
                (string step, string what, string code, Func<string, string> edit)[] assertions = new (string, string, string, Func<string, string>)[]
                {
                    ("(10)", "SubjectConfirmationData を持つ SubjectConfirmation の Method を holder-of-key にする（Recipient などは残す）", "NotBearer",
                        xml => Saml2XmlSigner.WithSubjectConfirmationMethod(xml, SpRoleResponseTests.HolderOfKey)),
                    ("(11)", "Assertion の Conditions に、評価できない条件（saml:Condition）を足す", "ConditionIndeterminate",
                        xml => Saml2XmlSigner.WithUnknownCondition(xml)),
                };

                foreach ((string step, string what, string code, Func<string, string> edit) in assertions)
                {
                    r.Step(step + " " + what + "。上流の鍵で署名し直す");

                    Acs assertion = await this.PostTransformedAsync(r, targetKey, upstream,
                        (xml, cert) => Saml2XmlSigner.SignResponseOnly(edit(xml), cert));

                    r.Verify(step + " サインインしない（bearer でない Assertion・評価できない条件の付いた Assertion は受けない。OpenTouryo#798）", !assertion.SignedIn,
                        "サインインしない", assertion.SignedIn ? "**サインインした**" : "サインインしない");

                    await SpRoleResponseTests.VerifyRefusedForAsync(r, probe, step, assertion, code);
                }

                r.Done();
            }
        }

        #endregion

        #region RT-577.3

        /// <summary>RT-577.3 ID 連携の ACS が、RSA-SHA1 で署名した上流の応答を受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstreamKind">上流（mpas / keycloak）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT577_3_ID連携のACSがRSA_SHA1で署名した応答を受けない(string targetKey, string upstreamKind)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                await using Upstream upstream = await this.OpenUpstreamAsync(probe, upstreamKind);

                TestReport r = this.Report("RT-577.3",
                    "ID 連携の ACS が、上流の鍵で正しく署名していても、署名の方式が RSA-SHA1（ダイジェストが SHA-1）の応答を受けない（上流：" + upstream.Name + "）",
                    "**SHA-1 の署名は、衝突を作れるので受けない**（Open棟梁 の部品が、受ける署名の方式を許可リストで限るようになった。OpenTouryo#822）。"
                    + "**以前は、鍵が合えば方式を問わずに受けていた。**",
                    "OpenTouryo#822 / #577");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 対照：Response を、上流の鍵で RSA-SHA256 で署名し直す");

                Acs control = await this.PostTransformedAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(xml, cert));

                r.Verify("サインインする（テストの署名を検証できる）", control.SignedIn,
                    "サインインする", control.SignedIn ? "サインインした" : "**サインインしない**");

                Assert.True(control.SignedIn, "前提: テストの署名で署名し直した応答でサインインできること");

                r.Step("(2) Response を、上流の鍵で RSA-SHA1（ダイジェストは SHA-1）で署名し直す");

                Acs sha1 = await this.PostTransformedAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(xml, cert,
                        System.Security.Cryptography.Xml.SignedXml.XmlDsigRSASHA1Url,
                        System.Security.Cryptography.Xml.SignedXml.XmlDsigSHA1Url));

                r.Verify("サインインしない（RSA-SHA1 の署名は受けない。OpenTouryo#822）", !sha1.SignedIn,
                    "サインインしない", sha1.SignedIn ? "**サインインした**" : "サインインしない");

                await SpRoleResponseTests.VerifyRefusedForAsync(r, probe, "(2)", sha1, "SignatureInvalid");

                r.Done();
            }
        }

        #endregion

        #region RT-533.1

        /// <summary>RT-533.1 ID 連携の ACS が、使った上流の応答を、開始の状態の Cookie ごと別のブラウザから送り直されても受けない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstreamKind">上流（mpas / keycloak）</param>
        /// <returns>Task</returns>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT533_1_ID連携のACSが使った応答の送り直しを受けない(string targetKey, string upstreamKind)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                await using Upstream upstream = await this.OpenUpstreamAsync(probe, upstreamKind);

                TestReport r = this.Report("RT-533.1",
                    "ID 連携の ACS が、使った上流の応答を、開始の状態の Cookie ごと別のブラウザから送り直されても受けない（上流：" + upstream.Name + "）",
                    "**SP は、bearer の Assertion の送り直しを防ぐ**（使った ID を、Assertion が有効な間は控える）。"
                    + "**以前は、開始の状態の Cookie をブラウザから消すだけで、写した Cookie と応答の組は、Cookie の期限（20 分）まで何度でも通った。**"
                    + "**送った要求の ID（照合済みの InResponseTo）を使い切りにする**（IdP から始まる応答は受けないので、これで足りる）",
                    "SAML Profiles §4.1.4.5 / #533");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                Dictionary<string, string> form;
                string acsUrl;
                string stateCookie;

                r.Step("(1) 1 つ目のブラウザで連携を始め、上流の応答と、下流が書いた開始の状態の Cookie の値を控えてから、その応答を ACS へ送る");

                using (IdPClient first = this.Client(targetKey))
                {
                    Saml2FederationResult fed = await upstream.ResponseAsync(first);

                    form = new Dictionary<string, string>(fed.AcsForm);
                    acsUrl = fed.AcsUrl;
                    stateCookie = first.IdFederationStateCookie();

                    Assert.False(string.IsNullOrEmpty(stateCookie), "前提: 下流が、開始の状態の Cookie を書くこと");

                    Acs used = await SpRoleResponseTests.PostToAcsAsync(r, first, acsUrl, form);

                    r.Verify("(1) 1 回目は、その応答でサインインする", used.SignedIn,
                        "サインインする", used.SignedIn ? "サインインした（" + used.Email + "）" : "**サインインしない**（HTTP " + used.Status + "）");

                    Assert.True(used.SignedIn, "前提: 1 回目はサインインできること");
                }

                r.Step("(2) 2 つ目のブラウザで連携を始め、開始の状態の Cookie を (1) で控えた値に置き換えて、同じ応答を ACS へ送り直す");

                using (IdPClient second = this.Client(targetKey))
                {
                    //  **2 つ目のブラウザも連携を始めておき、その状態の Cookie を、1 つ目の値で上書きする**（Cookie の名前は配備で変わる）。
                    Saml2FederationResult start = await Saml2Federation.StartAsync(second, upstream.IdpKey);

                    Assert.False(string.IsNullOrEmpty(start.SsoUrl), "前提: 2 つ目のブラウザでも、連携を始められること");

                    second.OverwriteCookie("id_federation_state", stateCookie);

                    Acs replay = await SpRoleResponseTests.PostToAcsAsync(r, second, acsUrl, form);

                    r.Verify("(2) 送り直しでは、サインインしない", !replay.SignedIn,
                        "サインインしない", replay.SignedIn ? "**サインインした（" + replay.Email + "）**" : "サインインしない（HTTP " + replay.Status + "）");
                }

                r.Done();
            }
        }

        #endregion

        #region RT-597.1

        /// <summary>RT-597.1 ID 連携の ACS が、ほかの SAML の実装で署名の検証を越えられた型の応答で、サインインしない</summary>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstreamKind">上流（mpas / keycloak）</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **似た製品の過去の脆弱性（GitHub の advisory）を、MPAS の同じ口に当てたもの**（#597。仕分けは `ANALYSIS-IdP.cve.md`）。
        /// **署名の検証は Open棟梁 の部品（`SignedXml2`）と .NET の `SignedXml` にあり、MPAS が受け持つのは、検証に渡す鍵（上流の設定の鍵だけ。#291）。**
        /// 部品の更新で検証が緩まっても気付けるよう、ACS の結果（サインインしたか）で測る。
        /// </remarks>
        [SkippableTheory]
        [MemberData(nameof(UpstreamCases))]
        public async Task RT597_1_ID連携のACSがほかの実装で署名の検証を越えた型の応答を受けない(string targetKey, string upstreamKind)
        {
            using (IdPClient probe = this.Client(targetKey))
            {
                await using Upstream upstream = await this.OpenUpstreamAsync(probe, upstreamKind);

                //  **ほかの上流の鍵**（MPAS の上流には Keycloak のレルムの鍵、Keycloak の上流には MPAS の上流の鍵。どちらもテストの鍵）。
                string otherPfx = (upstreamKind == "mpas") ? KeycloakIdP.SamlSigningPfxFileName : "SHA256RSA_Upstream.pfx";

                TestReport r = this.Report("RT-597.1",
                    "ID 連携の ACS が、ほかの SAML の実装で署名の検証を越えられた型の応答（知らない鍵・ほかの上流の鍵・HMAC・DigestValue のコメント・参照が 2 つ・根が 2 つ）で、サインインしない（上流：" + upstream.Name + "）",
                    "**検証に使う鍵は、上流の設定の鍵だけ**（応答の `KeyInfo` の鍵・ほかの上流の鍵では通らない）。"
                    + "**署名の方式は、公開鍵の方式（RSA）だけ**（HMAC で、公開の値を鍵に使わない）。"
                    + "**ダイジェストは `DigestValue` の文字列の全体で照らし**、**署名の参照は 1 つだけ**、**根が 2 つの文字列は読まない**",
                    "SAML Core 5.4.2 / #291 / #597");

                r.Target(probe.Target.DisplayName + " POST " + Saml2Federation.AcsActionPath + " ← 上流 " + upstream);

                r.Step("(1) 対照：Response を、上流の鍵で署名し直す");

                Acs control = await this.PostTransformedAsync(r, targetKey, upstream,
                    (xml, cert) => Saml2XmlSigner.SignResponseOnly(xml, cert));

                r.Verify("(1) サインインする（テストの署名を検証できる）", control.SignedIn,
                    "サインインする", control.SignedIn ? "サインインした" : "**サインインしない**");

                Assert.True(control.SignedIn, "前提: テストの署名で署名し直した応答でサインインできること");

                //  **断った理由**（操作ログ。#631）：署名の検証で断るもの（(2)〜(6)）は `SignatureInvalid`、根が 2 つの文字列（(7)）は読まずに `Unreadable`。
                (string Step, string What, string Advisory, string Code, Func<string, X509Certificate2, string> Edit)[] cases =
                    new (string, string, string, string, Func<string, X509Certificate2, string>)[]
                {
                    ("(2)", "どこにも登録していない鍵で署名し、その証明書を KeyInfo に入れる",
                        "xml-crypto GHSA-2xp3-57p7-qf4v・pysaml2 GHSA-5p3x-r448-pc62", "SignatureInvalid",
                        (xml, cert) =>
                        {
                            using (X509Certificate2 unregistered = Saml2XmlSigner.NewUnregisteredCertificate())
                            {
                                return Saml2XmlSigner.SignResponseOnly(xml, unregistered);
                            }
                        }),
                    ("(3)", "ほかの上流の鍵で署名する（その証明書を KeyInfo に入れる）",
                        "Sustainsys.Saml2 GHSA-fv2h-753j-9g39", "SignatureInvalid",
                        (xml, cert) =>
                        {
                            using (X509Certificate2 other = Saml2.LoadIdPCertificate(probe, otherPfx))
                            {
                                return Saml2XmlSigner.SignResponseOnly(xml, other);
                            }
                        }),
                    ("(4)", "HMAC-SHA256 で、上流の証明書（公開の値）を鍵にして署名する",
                        "xml-crypto GHSA-c27r-x354-4m68", "SignatureInvalid",
                        (xml, cert) => Saml2XmlSigner.SignResponseWithHmac(xml, cert)),
                    ("(5)", "上流の鍵で署名した後に NameID を替え、DigestValue を「替えた後のダイジェストのコメント」＋「元のダイジェスト」にする",
                        "xml-crypto GHSA-x3m8-899r-f7c3", "SignatureInvalid",
                        (xml, cert) => Saml2XmlSigner.WithTamperedDigestInComment(
                            Saml2XmlSigner.SignResponseOnly(xml, cert),
                            signed => Saml2XmlSigner.WithEveryNameId(signed, "e2e597-" + Guid.NewGuid().ToString("N") + "@example.org"))),
                    ("(6)", "上流の鍵で、参照を 2 つ（Response と Assertion）持つ署名で署名する",
                        "xml-crypto GHSA-9p8x-f768-wp2g", "SignatureInvalid",
                        (xml, cert) => Saml2XmlSigner.SignResponseWithTwoReferences(xml, cert)),
                    ("(7)", "上流の鍵で署名した応答の後ろに、2 つ目の根の要素を足す",
                        "node-saml GHSA-5p8w-2mvw-38pv・passport-saml GHSA-m974-647v-whv7", "Unreadable",
                        (xml, cert) => Saml2XmlSigner.WithSecondRoot(Saml2XmlSigner.SignResponseOnly(xml, cert))),
                };

                foreach ((string step, string what, string advisory, string code, Func<string, X509Certificate2, string> edit) in cases)
                {
                    r.Step(step + " " + what + "（" + advisory + "）");

                    Acs acs = await this.PostTransformedAsync(r, targetKey, upstream, edit);

                    r.Verify(step + " サインインしない", !acs.SignedIn,
                        "サインインしない", acs.SignedIn ? "**サインインした（" + acs.Email + "）**" : "サインインしない");

                    await SpRoleResponseTests.VerifyRefusedForAsync(r, probe, step, acs, code);
                }

                r.Done();
            }
        }

        #endregion

        #region 中継

        /// <summary>ACS の結果</summary>
        private sealed class Acs
        {
            /// <summary>サインインしたか</summary>
            public bool SignedIn { get; set; }

            /// <summary>サインインした利用者のメアド（していなければ空）</summary>
            public string Email { get; set; }

            /// <summary>ACS の HTTP の状態コード</summary>
            public int Status { get; set; }

            /// <summary>ACS の応答の本文（HTML の文字参照を戻したもの。リダイレクトなら空）</summary>
            public string Body { get; set; }

            /// <summary>下流が送った AuthnRequest の ID（書き換える前の上流の応答の `InResponseTo`。操作ログの行を引く。#631）</summary>
            public string RequestId { get; set; }
        }

        /// <summary>新しいブラウザで ID 連携を始め、上流の POST の応答を書き換えて ACS へ POST する</summary>
        /// <param name="r">TestReport（500 になっていないかを確かめる）</param>
        /// <param name="targetKey">core / netfx</param>
        /// <param name="upstream">上流</param>
        /// <param name="transform">応答の XML を書き換える（XML・上流の証明書）</param>
        /// <returns>ACS の結果</returns>
        private async Task<Acs> PostTransformedAsync(
            TestReport r, string targetKey, Upstream upstream, Func<string, X509Certificate2, string> transform)
        {
            using (IdPClient client = this.Client(targetKey))
            using (X509Certificate2 cert = Saml2.LoadIdPCertificate(client, upstream.PfxFileName))
            {
                Saml2FederationResult fed = await upstream.ResponseAsync(client);

                string original = Saml2.FromPostValue(fed.AcsForm["SAMLResponse"]);
                Dictionary<string, string> form = new Dictionary<string, string>(fed.AcsForm);
                form["SAMLResponse"] = Saml2.ToPostValue(transform(original, cert));

                Acs acs = await SpRoleResponseTests.PostToAcsAsync(r, client, fed.AcsUrl, form);
                acs.RequestId = SpRoleResponseTests.InResponseToOf(original);

                return acs;
            }
        }

        /// <summary>書き換える前の上流の応答の `InResponseTo`（根の `Response` の属性。無ければ空）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>InResponseTo</returns>
        private static string InResponseToOf(string responseXml)
        {
            System.Xml.Linq.XAttribute a = System.Xml.Linq.XDocument.Parse(responseXml).Root.Attribute("InResponseTo");
            return (a == null) ? "" : a.Value;
        }

        /// <summary>
        /// ACS が断った理由（操作ログの行の理由の名前）を確かめる（#631）。
        /// **測りたい理由より先に、別の理由で断られて「通って」いないか**を見る（QUALITY.md 4 節）。
        /// </summary>
        /// <param name="r">TestReport</param>
        /// <param name="probe">IdPClient（下流。構成ファイルからログの場所を引く）</param>
        /// <param name="step">段の番号</param>
        /// <param name="acs">ACS の結果</param>
        /// <param name="expected">期待する理由の名前（`SAML2VerifyResult.Reasons` の名前）</param>
        /// <returns>Task</returns>
        /// <remarks>
        /// **操作ログを読めない配備では、理由の確かめだけを観測に落とす**（断ったことは「サインインしない」で検証している）。
        /// **読めるのに要求の ID の行が無いなら、落とす**（断る口が行を書かなくなった・書式が変わった）。
        /// </remarks>
        private static async Task VerifyRefusedForAsync(TestReport r, IdPClient probe, string step, Acs acs, string expected)
        {
            Assert.False(string.IsNullOrEmpty(acs.RequestId), "前提: 上流の応答に InResponseTo（下流が送った要求の ID）が在ること");

            SiteLog.Refusal refusal = await SiteLog.IdFederationRefusalAsync(probe.Config, acs.RequestId);

            if (!refusal.Readable)
            {
                r.Observe(step + " 断った理由（操作ログを読めないので観測）", "読めない（" + refusal.WhyUnreadable + "）", "期待する理由は " + expected);
                return;
            }

            r.VerifyEqual(step + " 断った理由（操作ログ）が " + expected, expected, refusal.Shown);
        }

        /// <summary>上流</summary>
        private sealed class Upstream : IAsyncDisposable
        {
            /// <summary>名前（報告に出す）</summary>
            public string Name { get; set; }

            /// <summary>オリジン</summary>
            public string Origin { get; set; }

            /// <summary>上流の署名の鍵（`RsaPfxFilePath` と同じフォルダのファイル名）</summary>
            public string PfxFileName { get; set; }

            /// <summary>新しいブラウザで、上流の POST の応答を得る（ACS へは送らない）</summary>
            public Func<IdPClient, Task<Saml2FederationResult>> ResponseAsync { get; set; }

            /// <summary>下流の管理画面の上流の鍵（連携を始めるボタン。空なら既定の上流）</summary>
            public string IdpKey { get; set; } = "";

            /// <summary>後始末</summary>
            public Func<Task> Cleanup { get; set; }

            /// <summary>報告に出す形</summary>
            /// <returns>名前とオリジン</returns>
            public override string ToString()
            {
                return this.Name + " " + this.Origin;
            }

            /// <summary>後始末する</summary>
            /// <returns>ValueTask</returns>
            public async ValueTask DisposeAsync()
            {
                if (this.Cleanup != null)
                {
                    await this.Cleanup();
                }
            }
        }

        /// <summary>上流を用意する（起動していなければ Skip する。Keycloak は、測る下流の管理画面で上流に足す）</summary>
        /// <param name="probe">IdPClient（下流）</param>
        /// <param name="kind">mpas / keycloak</param>
        /// <returns>上流</returns>
        private async Task<Upstream> OpenUpstreamAsync(IdPClient probe, string kind)
        {
            if (kind == "mpas")
            {
                string origin = await Saml2Federation.SkipIfNotAvailableAsync(probe);

                return new Upstream()
                {
                    Name = "MPAS",
                    Origin = origin,
                    PfxFileName = "SHA256RSA_Upstream.pfx",
                    ResponseAsync = client => SpRoleResponseTests.MpasResponseAsync(client, origin)
                };
            }

            string kc = await KeycloakIdP.SkipIfDownAsync();
            IdPClient admin = this.Client(probe.Target.Key);

            try
            {
                await KeycloakIdP.RegisterAsUpstreamAsync(admin, SpRoleResponseTests.KeycloakUpstreamKey, "saml2");
            }
            catch
            {
                admin.Dispose();
                throw;
            }

            return new Upstream()
            {
                Name = "Keycloak",
                Origin = kc,
                PfxFileName = KeycloakIdP.SamlSigningPfxFileName,
                ResponseAsync = SpRoleResponseTests.KeycloakResponseAsync,
                IdpKey = SpRoleResponseTests.KeycloakUpstreamKey,
                Cleanup = async () =>
                {
                    try
                    {
                        await IdFederationAdmin.DeleteAsync(admin, SpRoleResponseTests.KeycloakUpstreamKey);
                    }
                    finally
                    {
                        admin.Dispose();
                    }
                }
            };
        }

        /// <summary>下流で Keycloak との連携を始め、Keycloak にサインインして、POST の応答を得る（ACS へは送らない）</summary>
        private static async Task<Saml2FederationResult> KeycloakResponseAsync(IdPClient client)
        {
            Saml2FederationResult start = await Saml2Federation.StartAsync(client, SpRoleResponseTests.KeycloakUpstreamKey);

            Assert.False(string.IsNullOrEmpty(start.SsoUrl), "前提: Keycloak へ送られること");

            Saml2FederationResult fed = await KeycloakIdP.SamlResponseAsync(client, start.SsoUrl);

            Assert.True(fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse"),
                "前提: Keycloak が POST の応答を返すこと（着いた先 " + fed.LandedOn + "）");

            return fed;
        }

        /// <summary>上流の MPAS にサインインし、下流で連携を始め、上流の POST の応答を得る（ACS へは送らない）</summary>
        private static async Task<Saml2FederationResult> MpasResponseAsync(IdPClient client, string upstream)
        {
            Assert.True(await IdFederation.SignInUpstreamAsync(client, upstream), "前提: 上流にサインインできること");

            Saml2FederationResult fed = await Saml2Federation.StartAsync(client);

            Assert.False(string.IsNullOrEmpty(fed.SsoUrl), "前提: 上流へ送られること");

            fed = await Saml2Federation.FollowSsoAsync(client, fed.SsoUrl, fed, false);

            Assert.True(fed.AcsForm != null && fed.AcsForm.ContainsKey("SAMLResponse"), "前提: 上流が POST の応答を返すこと");

            return fed;
        }

        /// <summary>ACS へ POST し、結果（サインインしたか・誰で）を返す</summary>
        private static async Task<Acs> PostToAcsAsync(TestReport r, IdPClient client, string acsUrl, Dictionary<string, string> form)
        {
            HttpResponseMessage res = await client.PostFormAsync(acsUrl, form);
            int status = (int)res.StatusCode;

            //  **net48 版は、例外をエラー画面（`/Error/Index`）への 302 にする**ので、その形も落とす（`UnreadableInput` と同じ）。
            bool toErrorScreen = res.Headers.Location != null
                && res.Headers.Location.ToString().IndexOf("/Error/Index", StringComparison.OrdinalIgnoreCase) >= 0;

            r.Verify("ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）", status != 500 && !toErrorScreen,
                "どちらでもない",
                (status == 500) ? "**500**" : toErrorScreen ? "**例外のエラー画面へ " + status + "**" : "HTTP " + status);

            Acs acs = new Acs()
            {
                Status = status,
                //  **net10.0 版は、画面の日本語を数値文字参照で出す**ので、戻してから読む。
                Body = (res.Headers.Location == null) ? WebUtility.HtmlDecode(await res.Content.ReadAsStringAsync()) : ""
            };

            acs.SignedIn = await Saml2Federation.IsSignedInAsync(client);
            acs.Email = acs.SignedIn ? await Saml2Federation.SignedInEmailAsync(client) : "";

            return acs;
        }

        #endregion

        #region 判定と値

        /// <summary>狙われる利用者でサインインせず、サインインしたなら、署名した値の利用者（`signer`）であることを確かめる</summary>
        /// <param name="r">TestReport</param>
        /// <param name="acs">ACS の結果</param>
        /// <param name="victim">狙われる利用者のメアド</param>
        /// <param name="signer">署名した Assertion の NameID（サインインしてよい利用者）</param>
        /// <param name="what">何の値の利用者か（報告に出す）</param>
        /// <param name="signerShown">
        /// 検証の文面に出す、署名した NameID の呼び名。**実行ごとに作る値は、文面に出さない**（`TESTCASES.md` が作り直しのたびに変わる）。
        /// 省けば `signer` をそのまま出す
        /// </param>
        private static void VerifySignerOrRefused(TestReport r, Acs acs, string victim, string signer, string what, string signerShown = null)
        {
            bool isVictim = acs.SignedIn && string.Equals(acs.Email, victim, StringComparison.OrdinalIgnoreCase);
            bool isSigner = acs.SignedIn && string.Equals(acs.Email, signer, StringComparison.OrdinalIgnoreCase);

            r.Verify(what + " の利用者（" + victim + "）でサインインしない。サインインしたなら、署名した NameID（" + (signerShown ?? signer) + "）の利用者",
                !acs.SignedIn || (isSigner && !isVictim),
                "サインインしないか、署名した NameID の利用者",
                !acs.SignedIn ? "サインインしない"
                    : isVictim ? "**狙われる利用者でサインインした**"
                    : isSigner ? "署名した NameID の利用者（" + signer + "）でサインインした"
                    : "**別の利用者（" + acs.Email + "）でサインインした**");
        }

        /// <summary>属性の mail・uid・email_verified を外す（メアドを NameID から決めさせる）</summary>
        private static string WithoutUserAttributes(string xml)
        {
            return Saml2XmlSigner.WithAttribute(
                Saml2XmlSigner.WithAttribute(
                    Saml2XmlSigner.WithAttribute(xml, Saml2XmlSigner.AttrMail, null),
                    Saml2XmlSigner.AttrUid, null),
                Saml2XmlSigner.AttrEmailVerified, null);
        }

        /// <summary>画面のエラーの文言（報告に出す。タグを外し、200 文字まで）</summary>
        private static string MessageOf(string body)
        {
            System.Text.RegularExpressions.Match m = System.Text.RegularExpressions.Regex.Match(
                body ?? "", "class=\"text-danger[^\"]*\"[^>]*>([\\s\\S]{0,600})");
            string text = System.Text.RegularExpressions.Regex.Replace(m.Success ? m.Groups[1].Value : (body ?? ""), "<[^>]*>", " ");
            text = System.Text.RegularExpressions.Regex.Replace(text, "\\s+", " ").Trim();

            return (text.Length <= 200) ? text : text.Substring(0, 200);
        }

        /// <summary>狙われる利用者（下流の 2 人目のテスト利用者）のメアド</summary>
        private static string VictimEmail(string targetKey)
        {
            return TestEnv.SecondUserName(targetKey) + "@example.com";
        }

        #endregion
    }
}
