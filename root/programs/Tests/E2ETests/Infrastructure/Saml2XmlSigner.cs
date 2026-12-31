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
//* クラス名        ：Saml2XmlSigner
//* クラス日本語名  ：SAML2 の XML 署名と、応答の書き換え（テスト用）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/12  玄人 幸道         新規（Assertion だけを署名した応答・Response の Issuer が無い応答・DTD を含む XML を作る。#529）
//*  2026/12/12  玄人 幸道         ID 連携の ACS（SP の役）への攻撃の書き換えを足した（NameID のコメント・属性・宛先・期限・InResponseTo・XML Signature Wrapping の型。#485）
//*  2026/12/13  玄人 幸道         IdP の役（/saml2request）への攻撃の書き換えを足した（署名した要求を包む・Issuer のコメント。#484）
//*  2026/12/13  玄人 幸道         Response の Destination を外す WithoutDestination を足した（OpenTouryo#792。#539）
//*  2026/12/16  玄人 幸道         SubjectConfirmation の Method を替える・知らない条件を足す書き換えを足した（OpenTouryo#798。#573）
//*  2026/12/18  玄人 幸道         署名の方式（RSA-SHA1 など）を選んで Response を署名し直す版を足した（OpenTouryo#822。#577）
//*  2026/12/29  玄人 幸道         XML 署名の部品の過去の脆弱性の型（HMAC の鍵の取り違え・DigestValue のコメント・参照が 2 つ・根が 2 つ・知らない鍵）を作る書き換えを足した（#597）
//**********************************************************************************

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

/// <summary>MultiPurposeAuthSite.Tests.E2E.Infrastructure</summary>
namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// SAML2 の XML（応答・要求）に、XML 署名（enveloped・Exclusive C14N・RSA-SHA256）を付ける。応答を書き換える。
    /// </summary>
    /// <remarks>
    /// **この製品の IdP は、応答の Response だけを署名し、Assertion を署名しない**（Open棟梁 の `SAML2Client.CreatePostResponse`）。
    /// **Assertion だけを署名した応答（SAML Profiles §4.1.4.5 の形。OpenTouryo#769）は、テストの側で署名し直して作る。**
    ///
    /// **署名は .NET の `System.Security.Cryptography.Xml` で付ける**（検証する側の Open棟梁 の `SignedXml2` とは別の実装。#529 で決めた）。
    /// 実装側の部品は使わない（`JwsSigner`・`Saml2.ToSignedRedirectQuery` と同じ考え）。
    ///
    /// **XML は DTD を処理せずに読む**（`XmlResolver = null`・`DtdProcessing.Prohibit`）。DTD を足すのは `WithDoctype` で、文字列として足す。
    /// </remarks>
    public static class Saml2XmlSigner
    {
        /// <summary>SAML 2.0 Assertion の名前空間</summary>
        private const string UrnAssertion = "urn:oasis:names:tc:SAML:2.0:assertion";

        /// <summary>SAML 2.0 Protocol の名前空間</summary>
        private const string UrnProtocol = "urn:oasis:names:tc:SAML:2.0:protocol";

        /// <summary>XML 署名の名前空間</summary>
        private const string UrnDSig = "http://www.w3.org/2000/09/xmldsig#";

        /// <summary>属性の `mail` の Name（Open棟梁 の `SAML2Const.UrnOidMail`。上流がメアドを入れる）</summary>
        public const string AttrMail = "urn:oid:0.9.2342.19200300.100.1.3";

        /// <summary>属性の `uid` の Name（Open棟梁 の `SAML2Const.UrnOidUid`。下流が新しい利用者の名前に使う）</summary>
        public const string AttrUid = "urn:oid:0.9.2342.19200300.100.1.1";

        /// <summary>属性の `email_verified` の Name（下流が、既存のアカウントに結ぶかを決める。#140）</summary>
        public const string AttrEmailVerified = "email_verified";

        #region 署名

        /// <summary>Assertion だけを署名した応答にする（Response の署名は外す）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="cert">IdP の証明書（秘密鍵付き）</param>
        /// <returns>Assertion だけを署名した応答</returns>
        /// <remarks>
        /// **署名の位置は、Assertion の Issuer の直後**（SAML Core 2.3.3 のスキーマの順。Issuer・Signature・Subject…）。
        /// </remarks>
        public static string SignAssertionOnly(string responseXml, X509Certificate2 cert)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(responseXml));
            XmlNamespaceManager ns = Saml2XmlSigner.NamespacesOf(doc);

            XmlNodeList assertions = doc.SelectNodes("/samlp:Response/saml:Assertion", ns);

            if (assertions.Count != 1)
            {
                throw new InvalidOperationException("応答に Assertion が 1 つではありません（" + assertions.Count + "）。");
            }

            Saml2XmlSigner.Sign(doc, (XmlElement)assertions[0], cert);

            return doc.OuterXml;
        }

        /// <summary>Response だけを署名し直した応答にする（Assertion の署名は外す）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="cert">IdP の証明書（秘密鍵付き）</param>
        /// <returns>Response だけを署名した応答</returns>
        /// <remarks>
        /// **署名の位置は、Response の Issuer の直後。Issuer が無ければ、先頭の子**（SAML Core 3.2.2 のスキーマの順。Issuer?・Signature?・…）。
        /// </remarks>
        public static string SignResponseOnly(string responseXml, X509Certificate2 cert)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(responseXml));

            Saml2XmlSigner.Sign(doc, doc.DocumentElement, cert);

            return doc.OuterXml;
        }

        /// <summary>Response だけを、署名の方式とダイジェストの方式を選んで署名し直した応答にする（#577）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="cert">IdP の証明書（秘密鍵付き）</param>
        /// <param name="signatureMethod">署名の方式（`SignedXml.XmlDsigRSASHA1Url` など）</param>
        /// <param name="digestMethod">ダイジェストの方式（`SignedXml.XmlDsigSHA1Url` など）</param>
        /// <returns>Response だけを署名した応答</returns>
        /// <remarks>**RSA-SHA1 は、Open棟梁 の部品が受けない方式**（OpenTouryo#822。許可リスト）。</remarks>
        public static string SignResponseOnly(string responseXml, X509Certificate2 cert, string signatureMethod, string digestMethod)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(responseXml));

            Saml2XmlSigner.Sign(doc, doc.DocumentElement, cert, signatureMethod, digestMethod);

            return doc.OuterXml;
        }

        /// <summary>要求（AuthnRequest）を署名する（POST Binding。XML の中に署名を入れる）</summary>
        /// <param name="requestXml">要求の XML</param>
        /// <param name="cert">SP の証明書（秘密鍵付き）</param>
        /// <returns>署名した要求</returns>
        public static string SignRequest(string requestXml, X509Certificate2 cert)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(requestXml));

            Saml2XmlSigner.Sign(doc, doc.DocumentElement, cert);

            return doc.OuterXml;
        }

        /// <summary>要素を、その ID 属性で参照して署名する（enveloped・Exclusive C14N・RSA-SHA256・SHA-256）</summary>
        /// <param name="doc">XmlDocument</param>
        /// <param name="target">署名する要素（ID 属性が在ること）</param>
        /// <param name="cert">証明書（秘密鍵付き）</param>
        /// <param name="signatureMethod">署名の方式（既定は RSA-SHA256。#577）</param>
        /// <param name="digestMethod">ダイジェストの方式（既定は SHA-256。#577）</param>
        private static void Sign(XmlDocument doc, XmlElement target, X509Certificate2 cert,
            string signatureMethod = SignedXml.XmlDsigRSASHA256Url, string digestMethod = SignedXml.XmlDsigSHA256Url)
        {
            string id = target.GetAttribute("ID");

            if (string.IsNullOrEmpty(id))
            {
                throw new InvalidOperationException("署名する要素に ID 属性がありません: " + target.Name);
            }

            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                SignedXml signed = new SignedXml(doc) { SigningKey = rsa };
                signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
                signed.SignedInfo.SignatureMethod = signatureMethod;

                Reference reference = new Reference("#" + id) { DigestMethod = digestMethod };
                reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
                reference.AddTransform(new XmlDsigExcC14NTransform());
                signed.AddReference(reference);

                KeyInfo keyInfo = new KeyInfo();
                keyInfo.AddClause(new KeyInfoX509Data(cert));
                signed.KeyInfo = keyInfo;

                signed.ComputeSignature();

                Saml2XmlSigner.Place(doc, target, signed);
            }
        }

        /// <summary>署名の要素を、署名した要素の Issuer の直後（Issuer が無ければ先頭の子）に置く</summary>
        /// <param name="doc">XmlDocument</param>
        /// <param name="target">署名した要素</param>
        /// <param name="signed">署名を計算した SignedXml</param>
        private static void Place(XmlDocument doc, XmlElement target, SignedXml signed)
        {
            XmlElement signature = (XmlElement)doc.ImportNode(signed.GetXml(), true);
            XmlElement issuer = target["Issuer", Saml2XmlSigner.UrnAssertion];

            if (issuer != null)
            {
                target.InsertAfter(signature, issuer);
            }
            else
            {
                target.PrependChild(signature);
            }
        }

        #endregion

        #region XML 署名の部品の過去の脆弱性の型（#597）

        /// <summary>署名に使う、どこにも登録していない鍵の証明書を作る（RSA 2048 ビット・自己署名。秘密鍵付き）</summary>
        /// <returns>X509Certificate2（使い終わったら Dispose する）</returns>
        /// <remarks>
        /// **攻撃者が自分の鍵で署名し、その証明書を `KeyInfo` に入れた応答**を作るのに使う
        /// （xml-crypto の GHSA-2xp3-57p7-qf4v・pysaml2 の GHSA-5p3x-r448-pc62。受ける側が `KeyInfo` の鍵で検証すると通る）。
        /// </remarks>
        public static X509Certificate2 NewUnregisteredCertificate()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest req = new CertificateRequest(
                    "CN=e2e597-unregistered", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }
        }

        /// <summary>Response を、HMAC-SHA256 で署名し直す（`KeyInfo` には上流の証明書を入れる）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="cert">上流の証明書（`KeyInfo` に入れる。**秘密鍵は使わない**）</param>
        /// <returns>HMAC で署名した応答</returns>
        /// <remarks>
        /// **HMAC の鍵は、上流の証明書の PEM**（公開の値なので、誰でも作れる）。
        /// **受ける側が、署名の方式をメッセージに従って選び、公開鍵の値を HMAC の鍵に使うと通る**（鍵の取り違え。xml-crypto の GHSA-c27r-x354-4m68）。
        /// </remarks>
        public static string SignResponseWithHmac(string responseXml, X509Certificate2 cert)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(responseXml));
            XmlElement target = doc.DocumentElement;

            using (HMACSHA256 hmac = new HMACSHA256(System.Text.Encoding.ASCII.GetBytes(cert.ExportCertificatePem())))
            {
                SignedXml signed = new SignedXml(doc);
                signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;

                Reference reference = new Reference("#" + target.GetAttribute("ID")) { DigestMethod = SignedXml.XmlDsigSHA256Url };
                reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
                reference.AddTransform(new XmlDsigExcC14NTransform());
                signed.AddReference(reference);

                KeyInfo keyInfo = new KeyInfo();
                keyInfo.AddClause(new KeyInfoX509Data(cert));
                signed.KeyInfo = keyInfo;

                signed.ComputeSignature(hmac);

                Saml2XmlSigner.Place(doc, target, signed);
            }

            return doc.OuterXml;
        }

        /// <summary>Response を、上流の鍵で、参照（`Reference`）を 2 つ持つ署名で署名し直す（Response と Assertion）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="cert">上流の証明書（秘密鍵付き）</param>
        /// <returns>参照を 2 つ持つ署名の応答（**署名の値そのものは正しい**）</returns>
        /// <remarks>
        /// **SAML の署名は、署名する要素の根の ID を指す参照を 1 つだけ持つ**（SAML Core 5.4.2 の MUST）。
        /// **参照の数を見ずに、どれか 1 つが合えばよいとすると、署名していない要素を署名したと取り違える**（xml-crypto の GHSA-9p8x-f768-wp2g）。
        /// </remarks>
        public static string SignResponseWithTwoReferences(string responseXml, X509Certificate2 cert)
        {
            XmlDocument doc = Saml2XmlSigner.Load(Saml2.RemoveXmlSignatures(responseXml));
            XmlElement target = doc.DocumentElement;
            XmlElement assertion = (XmlElement)doc.SelectSingleNode("/samlp:Response/saml:Assertion", Saml2XmlSigner.NamespacesOf(doc));

            if (assertion == null || string.IsNullOrEmpty(assertion.GetAttribute("ID")))
            {
                throw new InvalidOperationException("応答に、ID の在る Assertion がありません。");
            }

            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                SignedXml signed = new SignedXml(doc) { SigningKey = rsa };
                signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
                signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;

                foreach (string id in new string[] { target.GetAttribute("ID"), assertion.GetAttribute("ID") })
                {
                    Reference reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
                    reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
                    reference.AddTransform(new XmlDsigExcC14NTransform());
                    signed.AddReference(reference);
                }

                KeyInfo keyInfo = new KeyInfo();
                keyInfo.AddClause(new KeyInfoX509Data(cert));
                signed.KeyInfo = keyInfo;

                signed.ComputeSignature();

                Saml2XmlSigner.Place(doc, target, signed);
            }

            return doc.OuterXml;
        }

        /// <summary>
        /// Response を署名した応答の中身を書き換え、Response の署名の `DigestValue` を、
        /// 「書き換えた後のダイジェストを入れたコメント」＋「元のダイジェスト」にする
        /// </summary>
        /// <param name="signedResponseXml">Response を署名した応答の XML</param>
        /// <param name="tamper">中身を書き換える（Response の署名の要素は残す）</param>
        /// <returns>書き換えた応答（**SignedInfo の正規化（コメントを落とす）は元のまま**なので、署名の値は合ったまま）</returns>
        /// <remarks>
        /// **`DigestValue` の最初の子のノードの値を読む実装は、コメントの中の（書き換えた後の）ダイジェストと照らす**ので、
        /// 書き換えた中身のダイジェストも、SignedInfo の署名も合ってしまう（xml-crypto の GHSA-x3m8-899r-f7c3）。
        /// **要素の文字列の全体（コメントを除く）を読めば、元のダイジェストと照らすので、書き換えに気付く。**
        /// </remarks>
        public static string WithTamperedDigestInComment(string signedResponseXml, Func<string, string> tamper)
        {
            XmlDocument doc = Saml2XmlSigner.Load(tamper(signedResponseXml));
            XmlNamespaceManager ns = Saml2XmlSigner.NamespacesOf(doc);
            XmlNode digest = doc.SelectSingleNode("/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestValue", ns);

            if (digest == null)
            {
                throw new InvalidOperationException("Response の署名の DigestValue がありません。");
            }

            string original = digest.InnerText;

            //  **書き換えた後の Response のダイジェスト**（enveloped で署名の要素を外し、Exclusive C14N にして SHA-256）。
            XmlDocument copy = (XmlDocument)doc.Clone();
            XmlNode signature = copy.SelectSingleNode("/samlp:Response/ds:Signature", Saml2XmlSigner.NamespacesOf(copy));
            signature.ParentNode.RemoveChild(signature);

            XmlDsigExcC14NTransform c14n = new XmlDsigExcC14NTransform();
            c14n.LoadInput(copy);

            string tampered;

            using (System.IO.Stream stream = (System.IO.Stream)c14n.GetOutput(typeof(System.IO.Stream)))
            using (SHA256 sha256 = SHA256.Create())
            {
                tampered = Convert.ToBase64String(sha256.ComputeHash(stream));
            }

            digest.RemoveAll();
            digest.AppendChild(doc.CreateComment(tampered));
            digest.AppendChild(doc.CreateTextNode(original));

            return doc.OuterXml;
        }

        /// <summary>XML の後ろに、2 つ目の根の要素（中身の無い Response）を足す</summary>
        /// <param name="xml">XML</param>
        /// <returns>根の要素が 2 つある文字列（**XML の文書としては読めない**）</returns>
        /// <remarks>
        /// **根が 2 つの文字列を、読み方によって 1 つ目と 2 つ目のどちらかの根で読む実装は、署名を確かめた根と、値を読む根が分かれうる**
        /// （node-saml の GHSA-5p8w-2mvw-38pv・passport-saml の GHSA-m974-647v-whv7）。
        /// </remarks>
        public static string WithSecondRoot(string xml)
        {
            return xml + "<samlp:Response xmlns:samlp=\"" + Saml2XmlSigner.UrnProtocol + "\" ID=\"_e2e597_second_root\" />";
        }

        #endregion

        #region 書き換え

        /// <summary>Response の直下の Issuer を外す（Assertion の Issuer は残す）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>Response の Issuer が無い応答（**Response の署名は合わなくなる**。署名し直して使う）</returns>
        /// <remarks>**Response の Issuer は任意**（SAML Core 3.2.2。OpenTouryo#777）。</remarks>
        public static string RemoveResponseIssuer(string responseXml)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);
            XmlElement issuer = doc.DocumentElement["Issuer", Saml2XmlSigner.UrnAssertion];

            if (issuer == null)
            {
                throw new InvalidOperationException("応答の Response に Issuer がありません。");
            }

            doc.DocumentElement.RemoveChild(issuer);

            return doc.OuterXml;
        }

        /// <summary>Response の InResponseTo を書き換える（Assertion の SubjectConfirmationData は残す）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="inResponseTo">InResponseTo</param>
        /// <returns>書き換えた応答</returns>
        public static string WithResponseInResponseTo(string responseXml, string inResponseTo)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);

            if (!doc.DocumentElement.HasAttribute("InResponseTo"))
            {
                throw new InvalidOperationException("応答の Response に InResponseTo がありません。");
            }

            doc.DocumentElement.SetAttribute("InResponseTo", inResponseTo);

            return doc.OuterXml;
        }

        /// <summary>Assertion の NameID の値を書き換える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="nameId">NameID の値</param>
        /// <returns>書き換えた応答</returns>
        public static string WithNameId(string responseXml, string nameId)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);
            XmlNamespaceManager ns = Saml2XmlSigner.NamespacesOf(doc);
            XmlNode node = doc.SelectSingleNode("/samlp:Response/saml:Assertion/saml:Subject/saml:NameID", ns);

            if (node == null)
            {
                throw new InvalidOperationException("応答に NameID がありません。");
            }

            node.InnerText = nameId;

            return doc.OuterXml;
        }

        /// <summary>署名した Assertion の前に、署名の無い別の Assertion を挿す（XML Signature Wrapping）</summary>
        /// <param name="responseXml">応答の XML（Assertion を署名したもの）</param>
        /// <param name="nameId">挿す Assertion の NameID の値</param>
        /// <returns>Assertion が 2 つの応答</returns>
        /// <remarks>
        /// **挿す Assertion は、署名した Assertion の写しから署名を外し、ID と NameID だけを替えたもの。**
        /// 検証する側が「署名した Assertion」と「値を読む Assertion」を取り違えると、挿した値でサインインできる。
        /// </remarks>
        public static string WithWrappedAssertion(string responseXml, string nameId)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);
            XmlNamespaceManager ns = Saml2XmlSigner.NamespacesOf(doc);
            XmlElement signedAssertion = (XmlElement)doc.SelectSingleNode("/samlp:Response/saml:Assertion", ns);

            if (signedAssertion == null)
            {
                throw new InvalidOperationException("応答に Assertion がありません。");
            }

            XmlElement evil = (XmlElement)signedAssertion.CloneNode(true);
            XmlElement signature = evil["Signature", Saml2XmlSigner.UrnDSig];

            if (signature != null)
            {
                evil.RemoveChild(signature);
            }

            evil.SetAttribute("ID", Saml2.NewId());

            XmlNode evilNameId = evil.SelectSingleNode("saml:Subject/saml:NameID", ns);

            if (evilNameId != null)
            {
                evilNameId.InnerText = nameId;
            }

            doc.DocumentElement.InsertBefore(evil, signedAssertion);

            return doc.OuterXml;
        }

        /// <summary>Assertion の NameID の値の途中に、XML のコメントを挟む（NameID の値は変えない）</summary>
        /// <param name="responseXml">応答の XML（署名したもの）</param>
        /// <param name="at">挟む位置（NameID の値の先頭からの文字数）</param>
        /// <returns>書き換えた応答（**署名はそのまま合う**）</returns>
        /// <remarks>
        /// **Exclusive C14N（コメントを含まない版）は、コメントを落として正規化する**（XML Signature の同じ文書の参照。#485）。
        /// **署名し直さなくても、署名は合ったまま**になる。
        /// 値を読む側が、要素の文字列の全体ではなく最初の文字列のノードだけを読むと、コメントの前までの値を NameID と取り違える
        /// （`victim@example.com<!---->.evil` を `victim@example.com` と読む）。
        /// </remarks>
        public static string WithNameIdComment(string responseXml, int at)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                foreach (XmlNode node in doc.SelectNodes("//saml:Assertion/saml:Subject/saml:NameID", ns))
                {
                    string value = node.InnerText;

                    if (at <= 0 || value.Length <= at)
                    {
                        throw new InvalidOperationException("NameID の値の途中ではありません（" + at + " / " + value.Length + "）。");
                    }

                    node.InnerText = "";
                    node.AppendChild(doc.CreateTextNode(value.Substring(0, at)));
                    node.AppendChild(doc.CreateComment(""));
                    node.AppendChild(doc.CreateTextNode(value.Substring(at)));
                }
            });
        }

        /// <summary>Assertion の属性の値を替える（null なら属性を外す。無ければ足す）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="name">属性の Name（`urn:oid:...`・`email_verified`）</param>
        /// <param name="value">値（null なら外す）</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithAttribute(string responseXml, string name, string value)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                foreach (XmlElement assertion in doc.SelectNodes("//saml:Assertion", ns))
                {
                    Saml2XmlSigner.SetAttributeIn(doc, ns, assertion, name, value);
                }
            });
        }

        /// <summary>Assertion の Subject の NameID を替える（どの Assertion も）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="nameId">NameID の値</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithEveryNameId(string responseXml, string nameId)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                foreach (XmlNode node in doc.SelectNodes("//saml:Assertion/saml:Subject/saml:NameID", ns))
                {
                    node.InnerText = nameId;
                }
            });
        }

        /// <summary>Response と Assertion の SubjectConfirmationData から、InResponseTo を外す（IdP から始まる応答の形）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithoutInResponseTo(string responseXml)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                doc.DocumentElement.RemoveAttribute("InResponseTo");

                foreach (XmlElement data in doc.SelectNodes("//saml:SubjectConfirmationData", ns))
                {
                    data.RemoveAttribute("InResponseTo");
                }
            });
        }

        /// <summary>Assertion の Conditions の Audience を替える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="audience">Audience</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithAudience(string responseXml, string audience)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlNodeList nodes = doc.SelectNodes("//saml:Conditions/saml:AudienceRestriction/saml:Audience", ns);

                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException("応答に Audience がありません。");
                }

                foreach (XmlNode node in nodes)
                {
                    node.InnerText = audience;
                }
            });
        }

        /// <summary>SubjectConfirmationData の Recipient を替える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="recipient">Recipient</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithRecipient(string responseXml, string recipient)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlNodeList nodes = doc.SelectNodes("//saml:SubjectConfirmationData[@Recipient]", ns);

                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException("応答に Recipient がありません。");
                }

                foreach (XmlElement data in nodes)
                {
                    data.SetAttribute("Recipient", recipient);
                }
            });
        }

        /// <summary>Response の Destination を替える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="destination">Destination</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithDestination(string responseXml, string destination)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                if (!doc.DocumentElement.HasAttribute("Destination"))
                {
                    throw new InvalidOperationException("応答の Response に Destination がありません。");
                }

                doc.DocumentElement.SetAttribute("Destination", destination);
            });
        }

        /// <summary>Response の Destination を外す（OpenTouryo#792。#539）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithoutDestination(string responseXml)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                if (!doc.DocumentElement.HasAttribute("Destination"))
                {
                    throw new InvalidOperationException("応答の Response に Destination がありません。");
                }

                doc.DocumentElement.RemoveAttribute("Destination");
            });
        }

        /// <summary>SubjectConfirmationData を持つ SubjectConfirmation の Method を替える（OpenTouryo#798。#573）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="method">Method（例：holder-of-key の `urn:oasis:names:tc:SAML:2.0:cm:holder-of-key`）</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        /// <remarks>
        /// **照合に使うのは、SubjectConfirmationData を持つ SubjectConfirmation**（SAML Profiles §4.1.4.3。部品も同じものを照合する）。
        /// その Method だけを替え、Recipient・NotOnOrAfter・InResponseTo は残す（**ほかの理由で断られない**ようにする）。
        /// </remarks>
        public static string WithSubjectConfirmationMethod(string responseXml, string method)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlNodeList nodes = doc.SelectNodes("//saml:Assertion/saml:Subject/saml:SubjectConfirmation[saml:SubjectConfirmationData]", ns);

                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException("応答に SubjectConfirmationData を持つ SubjectConfirmation がありません。");
                }

                foreach (XmlElement confirmation in nodes)
                {
                    confirmation.SetAttribute("Method", method);
                }
            });
        }

        /// <summary>Assertion の Conditions に、SAML Core 2.5.1 が定めない条件（`saml:Condition`）を足す（OpenTouryo#798。#573）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        /// <remarks>
        /// **`saml:Condition` は、拡張の条件を置くための抽象の要素**で、SP はそれを評価できない（SAML Core 2.5.1.1 の Indeterminate）。
        /// 部品の単体テスト（OpenTouryo#798）と同じ形にした。
        /// </remarks>
        public static string WithUnknownCondition(string responseXml)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlNodeList nodes = doc.SelectNodes("//saml:Assertion/saml:Conditions", ns);

                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException("応答に Conditions がありません。");
                }

                foreach (XmlElement conditions in nodes)
                {
                    conditions.AppendChild(doc.CreateElement("saml", "Condition", Saml2XmlSigner.UrnAssertion));
                }
            });
        }

        /// <summary>Response と Assertion の Issuer を替える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="issuer">Issuer</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        public static string WithIssuer(string responseXml, string issuer)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                foreach (XmlNode node in doc.SelectNodes("/samlp:Response/saml:Issuer | //saml:Assertion/saml:Issuer", ns))
                {
                    node.InnerText = issuer;
                }
            });
        }

        /// <summary>Assertion の有効期限（bearer の SubjectConfirmationData か、Conditions の NotOnOrAfter）だけを替える</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <param name="notOnOrAfter">NotOnOrAfter（UTC）</param>
        /// <param name="target">替える所</param>
        /// <returns>書き換えた応答（**署名は合わなくなる**。署名し直して使う）</returns>
        /// <remarks>
        /// **替える所を 1 つに絞る**（SAML Profiles §4.1.4.3 の SubjectConfirmationData の期限と、SAML Core 2.5.1.2 の Conditions の期限を、別々に測るため）。
        /// Conditions は NotBefore もその 10 分前にする（NotBefore は NotOnOrAfter より前。SAML Core 2.5.1.2）。
        /// SubjectConfirmationData には NotBefore を足さない（bearer では持たない。SAML Profiles §4.1.4.2）。発行の時刻は替えない。
        /// </remarks>
        public static string WithNotOnOrAfter(string responseXml, DateTime notOnOrAfter, ExpiryTarget target)
        {
            string after = notOnOrAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ");
            string before = notOnOrAfter.ToUniversalTime().AddMinutes(-10).ToString("yyyy-MM-ddTHH:mm:ssZ");
            string xpath = target == ExpiryTarget.Conditions ? "//saml:Conditions" : "//saml:SubjectConfirmationData";

            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlNodeList nodes = doc.SelectNodes(xpath, ns);

                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException("応答に " + target + " がありません。");
                }

                foreach (XmlElement e in nodes)
                {
                    e.SetAttribute("NotOnOrAfter", after);

                    if (target == ExpiryTarget.Conditions && e.HasAttribute("NotBefore"))
                    {
                        e.SetAttribute("NotBefore", before);
                    }
                }
            });
        }

        /// <summary>署名した Assertion を残したまま、署名の無い別の Assertion を置く（XML Signature Wrapping の型）</summary>
        /// <param name="responseXml">応答の XML（Assertion を署名したもの）</param>
        /// <param name="placement">置き方</param>
        /// <param name="nameId">置く Assertion の NameID</param>
        /// <param name="email">置く Assertion の属性の `mail`（`email_verified` は true にする）</param>
        /// <returns>書き換えた応答</returns>
        /// <remarks>
        /// **置く Assertion は、署名した Assertion の写しから署名を外し、ID・NameID・属性だけを替えたもの。**
        /// 検証する側が「署名した Assertion」と「値を読む Assertion」を取り違えると、置いた値でサインインできる。
        ///
        /// | 置き方 | 形 |
        /// |---|---|
        /// | `After` | Response の子の、署名した Assertion の後ろ |
        /// | `SignedInAdvice` | 置いた Assertion を Response の子にし、署名した Assertion をその `Advice` の中へ移す |
        /// </remarks>
        public static string WithEvilAssertion(string responseXml, EvilPlacement placement, string nameId, string email)
        {
            return Saml2XmlSigner.Edit(responseXml, (doc, ns) =>
            {
                XmlElement signedAssertion = (XmlElement)doc.SelectSingleNode("/samlp:Response/saml:Assertion", ns);

                if (signedAssertion == null || signedAssertion["Signature", Saml2XmlSigner.UrnDSig] == null)
                {
                    throw new InvalidOperationException("応答に、署名した Assertion がありません。");
                }

                XmlElement evil = Saml2XmlSigner.EvilCopyOf(doc, ns, signedAssertion, nameId, email);

                switch (placement)
                {
                    case EvilPlacement.After:
                        doc.DocumentElement.InsertAfter(evil, signedAssertion);
                        break;

                    case EvilPlacement.SignedInAdvice:
                        doc.DocumentElement.ReplaceChild(evil, signedAssertion);
                        XmlElement advice = doc.CreateElement("saml", "Advice", Saml2XmlSigner.UrnAssertion);
                        advice.AppendChild(signedAssertion);
                        XmlElement conditions = evil["Conditions", Saml2XmlSigner.UrnAssertion];

                        if (conditions != null)
                        {
                            evil.InsertAfter(advice, conditions);
                        }
                        else
                        {
                            evil.AppendChild(advice);
                        }

                        break;
                }
            });
        }

        /// <summary>Response だけを署名した応答を、署名の無い別の Response で包む（XML Signature Wrapping の型）</summary>
        /// <param name="responseXml">応答の XML（Response を署名したもの）</param>
        /// <param name="nameId">外側の Assertion の NameID</param>
        /// <param name="email">外側の Assertion の属性の `mail`（`email_verified` は true にする）</param>
        /// <returns>書き換えた応答</returns>
        /// <remarks>
        /// **外側の Response は、元の Response の写しから署名を外し、ID と Assertion の値を替えたもの。**
        /// **元の（署名した）Response は、外側の `Extensions` の中へ移す**（署名の参照 `#ID` は、元の Response を指したまま）。
        /// 検証する側が、署名の参照先が文書の要素（ルート）かを確かめないと、外側の値でサインインできる。
        /// </remarks>
        public static string WrapSignedResponse(string responseXml, string nameId, string email)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);
            XmlNamespaceManager ns = Saml2XmlSigner.NamespacesOf(doc);
            XmlElement original = doc.DocumentElement;

            if (original["Signature", Saml2XmlSigner.UrnDSig] == null)
            {
                throw new InvalidOperationException("応答の Response に署名がありません。");
            }

            XmlElement outer = (XmlElement)original.CloneNode(true);
            outer.RemoveChild(outer["Signature", Saml2XmlSigner.UrnDSig]);
            outer.SetAttribute("ID", Saml2.NewId());

            foreach (XmlElement assertion in outer.SelectNodes("saml:Assertion", ns))
            {
                XmlElement evil = Saml2XmlSigner.EvilCopyOf(doc, ns, assertion, nameId, email);
                outer.ReplaceChild(evil, assertion);
            }

            XmlElement extensions = doc.CreateElement("samlp", "Extensions", Saml2XmlSigner.UrnProtocol);
            XmlElement issuer = outer["Issuer", Saml2XmlSigner.UrnAssertion];

            if (issuer != null)
            {
                outer.InsertAfter(extensions, issuer);
            }
            else
            {
                outer.PrependChild(extensions);
            }

            doc.ReplaceChild(outer, original);
            extensions.AppendChild(original);

            return doc.OuterXml;
        }

        /// <summary>署名した AuthnRequest を、署名の無い別の AuthnRequest で包む（XML Signature Wrapping の型。#484）</summary>
        /// <param name="requestXml">要求の XML（AuthnRequest を署名したもの）</param>
        /// <param name="acsUrl">外側の要求の `AssertionConsumerServiceURL`</param>
        /// <returns>書き換えた要求と、外側の要求の ID</returns>
        /// <remarks>
        /// **外側の AuthnRequest は、元の要求の写しから署名を外し、ID と `AssertionConsumerServiceURL` を替えたもの。**
        /// **元の（署名した）要求は、外側の `Extensions` の中へ移す**（署名の参照 `#ID` は、元の要求を指したまま）。
        /// 検証する側が、署名の参照先が文書の要素（ルート）かを確かめないと、外側の値（ID・戻り先）で応答を作る。
        /// </remarks>
        public static Tuple<string, string> WrapSignedRequest(string requestXml, string acsUrl)
        {
            XmlDocument doc = Saml2XmlSigner.Load(requestXml);
            XmlElement original = doc.DocumentElement;

            if (original["Signature", Saml2XmlSigner.UrnDSig] == null)
            {
                throw new InvalidOperationException("要求に署名がありません。");
            }

            string outerId = Saml2.NewId();
            XmlElement outer = (XmlElement)original.CloneNode(true);
            outer.RemoveChild(outer["Signature", Saml2XmlSigner.UrnDSig]);
            outer.SetAttribute("ID", outerId);
            outer.SetAttribute("AssertionConsumerServiceURL", acsUrl);

            XmlElement extensions = doc.CreateElement("samlp", "Extensions", Saml2XmlSigner.UrnProtocol);
            XmlElement issuer = outer["Issuer", Saml2XmlSigner.UrnAssertion];

            if (issuer != null)
            {
                outer.InsertAfter(extensions, issuer);
            }
            else
            {
                outer.PrependChild(extensions);
            }

            doc.ReplaceChild(outer, original);
            extensions.AppendChild(original);

            return Tuple.Create(doc.OuterXml, outerId);
        }

        /// <summary>ルートの直下の Issuer の値の途中に、コメントを入れる（#484）</summary>
        /// <param name="xml">要求の XML</param>
        /// <param name="at">コメントを入れる位置（値の先頭からの文字数。0 より大きく、値の長さより小さい）</param>
        /// <returns>書き換えた要求（**XML の中の署名はそのまま合う**。`WithNameIdComment` と同じ理由）</returns>
        /// <remarks>
        /// **属性（`AssertionConsumerServiceURL`）の値にはコメントを入れられない**（XML 1.0 §2.5。コメントはマークアップの外にしか置けない）ので、
        /// 要素の文字列で値を運ぶ `Issuer` に入れる。値を読む側が最初の文字列のノードだけを読むと、コメントの前までを SP の識別子と取り違える。
        /// </remarks>
        public static string WithIssuerComment(string xml, int at)
        {
            return Saml2XmlSigner.Edit(xml, (doc, ns) =>
            {
                XmlElement issuer = doc.DocumentElement["Issuer", Saml2XmlSigner.UrnAssertion];

                if (issuer == null || at <= 0 || issuer.InnerText.Length <= at)
                {
                    throw new InvalidOperationException("Issuer の値の途中ではありません（" + at + "）。");
                }

                string value = issuer.InnerText;
                issuer.InnerText = "";
                issuer.AppendChild(doc.CreateTextNode(value.Substring(0, at)));
                issuer.AppendChild(doc.CreateComment(""));
                issuer.AppendChild(doc.CreateTextNode(value.Substring(at)));
            });
        }

        /// <summary>Assertion の写しから署名を外し、ID・NameID・属性を替える</summary>
        private static XmlElement EvilCopyOf(
            XmlDocument doc, XmlNamespaceManager ns, XmlElement assertion, string nameId, string email)
        {
            XmlElement evil = (XmlElement)assertion.CloneNode(true);
            XmlElement signature = evil["Signature", Saml2XmlSigner.UrnDSig];

            if (signature != null)
            {
                evil.RemoveChild(signature);
            }

            evil.SetAttribute("ID", Saml2.NewId());

            foreach (XmlNode node in evil.SelectNodes("saml:Subject/saml:NameID", ns))
            {
                node.InnerText = nameId;
            }

            Saml2XmlSigner.SetAttributeIn(doc, ns, evil, Saml2XmlSigner.AttrMail, email);
            Saml2XmlSigner.SetAttributeIn(doc, ns, evil, Saml2XmlSigner.AttrEmailVerified, "true");

            return evil;
        }

        /// <summary>Assertion の中の属性の値を替える（null なら外す。無ければ AttributeStatement に足す）</summary>
        private static void SetAttributeIn(
            XmlDocument doc, XmlNamespaceManager ns, XmlElement assertion, string name, string value)
        {
            XmlNodeList found = assertion.SelectNodes("saml:AttributeStatement/saml:Attribute[@Name='" + name + "']", ns);

            if (value == null)
            {
                foreach (XmlNode attr in found)
                {
                    attr.ParentNode.RemoveChild(attr);
                }

                return;
            }

            if (0 < found.Count)
            {
                foreach (XmlElement attr in found)
                {
                    foreach (XmlNode v in attr.SelectNodes("saml:AttributeValue", ns))
                    {
                        v.InnerText = value;
                    }
                }

                return;
            }

            XmlElement statement = assertion["AttributeStatement", Saml2XmlSigner.UrnAssertion];

            if (statement == null)
            {
                statement = doc.CreateElement("saml", "AttributeStatement", Saml2XmlSigner.UrnAssertion);
                assertion.AppendChild(statement);
            }

            XmlElement added = doc.CreateElement("saml", "Attribute", Saml2XmlSigner.UrnAssertion);
            added.SetAttribute("Name", name);
            XmlElement addedValue = doc.CreateElement("saml", "AttributeValue", Saml2XmlSigner.UrnAssertion);
            addedValue.InnerText = value;
            added.AppendChild(addedValue);
            statement.AppendChild(added);
        }

        /// <summary>XML を読み、書き換えて、文字列に戻す</summary>
        private static string Edit(string xml, Action<XmlDocument, XmlNamespaceManager> edit)
        {
            XmlDocument doc = Saml2XmlSigner.Load(xml);
            edit(doc, Saml2XmlSigner.NamespacesOf(doc));
            return doc.OuterXml;
        }

        /// <summary>XML の先頭（XML 宣言の後）に、内部サブセットの DTD を足す</summary>
        /// <param name="xml">XML</param>
        /// <returns>DTD を含む XML（**要素は変えない**ので、XML の中の署名はそのまま合う）</returns>
        /// <remarks>
        /// **足すのは、どこからも参照しない内部の実体 1 つ**（展開しても何も変わらない、害の無い DTD）。
        /// **DTD を含む XML は、署名が正しくても断られる**（OpenTouryo#770。XML 爆弾・XXE）。
        /// </remarks>
        public static string WithDoctype(string xml)
        {
            string root = Saml2XmlSigner.Load(xml).DocumentElement.Name;
            string doctype = "<!DOCTYPE " + root + " [<!ENTITY e2e \"e2e\">]>";

            if (xml.StartsWith("<?xml", StringComparison.Ordinal))
            {
                int end = xml.IndexOf("?>", StringComparison.Ordinal) + 2;
                return xml.Substring(0, end) + doctype + xml.Substring(end);
            }

            return doctype + xml;
        }

        #endregion

        #region 読み込み

        /// <summary>応答の（最初の）Assertion の NameID の値（無ければ空）</summary>
        /// <param name="responseXml">応答の XML</param>
        /// <returns>NameID の値</returns>
        public static string NameIdOf(string responseXml)
        {
            XmlDocument doc = Saml2XmlSigner.Load(responseXml);
            XmlNode node = doc.SelectSingleNode("//saml:Assertion/saml:Subject/saml:NameID", Saml2XmlSigner.NamespacesOf(doc));

            return (node == null) ? "" : node.InnerText;
        }

        /// <summary>XML を、DTD を処理せずに読む</summary>
        /// <param name="xml">XML</param>
        /// <returns>XmlDocument（空白を保つ）</returns>
        private static XmlDocument Load(string xml)
        {
            XmlDocument doc = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };

            using (System.IO.StringReader sr = new System.IO.StringReader(xml))
            using (XmlReader reader = XmlReader.Create(sr,
                new XmlReaderSettings() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                doc.Load(reader);
            }

            return doc;
        }

        /// <summary>samlp・saml・ds の接頭辞を引ける XmlNamespaceManager</summary>
        /// <param name="doc">XmlDocument</param>
        /// <returns>XmlNamespaceManager</returns>
        private static XmlNamespaceManager NamespacesOf(XmlDocument doc)
        {
            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("samlp", Saml2XmlSigner.UrnProtocol);
            ns.AddNamespace("saml", Saml2XmlSigner.UrnAssertion);
            ns.AddNamespace("ds", Saml2XmlSigner.UrnDSig);
            return ns;
        }

        #endregion
    }

    /// <summary>有効期限を替える所（`Saml2XmlSigner.WithNotOnOrAfter`。#485）</summary>
    public enum ExpiryTarget
    {
        /// <summary>bearer の SubjectConfirmationData の NotOnOrAfter</summary>
        SubjectConfirmationData,

        /// <summary>Conditions の NotOnOrAfter（と NotBefore）</summary>
        Conditions
    }

    /// <summary>署名の無い Assertion の置き方（`Saml2XmlSigner.WithEvilAssertion`。#485）</summary>
    public enum EvilPlacement
    {
        /// <summary>Response の子の、署名した Assertion の後ろ</summary>
        After,

        /// <summary>置いた Assertion を Response の子にし、署名した Assertion をその Advice の中へ移す</summary>
        SignedInAdvice
    }
}
