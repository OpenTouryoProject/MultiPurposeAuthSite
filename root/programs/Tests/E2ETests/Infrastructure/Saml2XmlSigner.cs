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
        private static void Sign(XmlDocument doc, XmlElement target, X509Certificate2 cert)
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
                signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;

                Reference reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
                reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
                reference.AddTransform(new XmlDsigExcC14NTransform());
                signed.AddReference(reference);

                KeyInfo keyInfo = new KeyInfo();
                keyInfo.AddClause(new KeyInfoX509Data(cert));
                signed.KeyInfo = keyInfo;

                signed.ComputeSignature();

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
}
