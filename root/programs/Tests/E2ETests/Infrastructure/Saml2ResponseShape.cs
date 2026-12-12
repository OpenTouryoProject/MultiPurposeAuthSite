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
//* クラス名        ：Saml2ResponseShape
//* クラス日本語名  ：IdP が出すすべての SAML2 の応答に、要求を知らなくても決まる形の規則を当てる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（#484。JSON の ResponseShape（#469）の SAML2 版）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Xml;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// **IdP の役が出す SAML2 の `<Response>` の形**を、**どのテストの応答でも**確かめる規則（#484）。
    /// </summary>
    /// <remarks>
    /// **要求を知らなくても決まる形だけ**を見る（#484 で決めた）。
    /// 要求・登録との照合（`InResponseTo`・`Destination`・`Audience`・`Recipient` の値）は、個別のテストで見る。
    ///
    /// | 規則 | 根拠 | 中身 |
    /// |---|---|---|
    /// | SH-SAML-1 | SAML Core 3.2.2 | 根は `samlp:Response`、`Version="2.0"`、`ID`・`IssueInstant` が在る、`Status/StatusCode` が在る |
    /// | SH-SAML-2 | SAML Profiles §4.1.4.2 | エラーなら Assertion を入れない。Success なら Assertion を 1 つ以上入れる |
    /// | SH-SAML-3 | SAML Profiles §4.1.4.2（Errata 05 の E26） | 応答の `Issuer`（在れば）と各 Assertion の `Issuer` は同じ発行者で、`Format` は省くか `entity` |
    /// | SH-SAML-4 | SAML Profiles §4.1.4.2（E26） | 各 Assertion に、bearer の `SubjectConfirmation` と、`Recipient`・`NotOnOrAfter` を持ち `NotBefore` を持たない `SubjectConfirmationData` が在る |
    /// | SH-SAML-5 | SAML Profiles §4.1.4.2（E26） | Assertion の組に `AuthnStatement` が 1 つ以上在り、各 Assertion に `AudienceRestriction/Audience` が在る |
    /// | SH-SAML-6 | SAML Profiles §4.1.3.5（Errata 05 の E93） | HTTP-POST の応答は、`Response` か各 `Assertion` が署名されている |
    /// | SH-SAML-7 | SAML Bindings §3.5.5.2 | 署名した応答（HTTP-POST）は `Destination` を持つ |
    /// </remarks>
    public static class Saml2ResponseShape
    {
        private const string NsP = "urn:oasis:names:tc:SAML:2.0:protocol";
        private const string NsA = "urn:oasis:names:tc:SAML:2.0:assertion";
        private const string NsDs = "http://www.w3.org/2000/09/xmldsig#";
        private const string FormatEntity = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
        private const string MethodBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
        private const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";

        /// <summary>規則を当てる（単体で確かめられるよう、報告と分けている）</summary>
        /// <param name="responseXml">応答の XML（HTTP-POST の `SAMLResponse` を base64 から戻したもの）</param>
        /// <returns>外れた規則（ID・根拠・実測）</returns>
        public static List<string[]> Inspect(string responseXml)
        {
            List<string[]> f = new List<string[]>();
            XmlDocument doc = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };

            try
            {
                using (XmlReader reader = XmlReader.Create(new System.IO.StringReader(responseXml ?? ""),
                    new XmlReaderSettings() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                {
                    doc.Load(reader);
                }
            }
            catch (XmlException e)
            {
                f.Add(new[] { "SH-SAML-1", "SAML Core 3.2.2", "XML として読めない（" + e.Message + "）" });
                return f;
            }

            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("samlp", NsP);
            ns.AddNamespace("saml", NsA);
            ns.AddNamespace("ds", NsDs);

            XmlElement root = doc.DocumentElement;

            if (root == null || root.LocalName != "Response" || root.NamespaceURI != NsP)
            {
                f.Add(new[] { "SH-SAML-1", "SAML Core 3.2.2", "根が samlp:Response でない（" + (root == null ? "無い" : root.Name) + "）" });
                return f;
            }

            if (root.GetAttribute("Version") != "2.0")
            {
                f.Add(new[] { "SH-SAML-1", "SAML Core 3.2.2", "Version が 2.0 でない（" + root.GetAttribute("Version") + "）" });
            }

            if (string.IsNullOrEmpty(root.GetAttribute("ID")) || string.IsNullOrEmpty(root.GetAttribute("IssueInstant")))
            {
                f.Add(new[] { "SH-SAML-1", "SAML Core 3.2.2", "ID か IssueInstant が無い" });
            }

            XmlElement statusCode = root.SelectSingleNode("samlp:Status/samlp:StatusCode", ns) as XmlElement;

            if (statusCode == null || string.IsNullOrEmpty(statusCode.GetAttribute("Value")))
            {
                f.Add(new[] { "SH-SAML-1", "SAML Core 3.2.2", "Status/StatusCode が無い" });
                return f;
            }

            bool success = statusCode.GetAttribute("Value") == StatusSuccess;
            XmlNodeList assertions = root.SelectNodes("saml:Assertion", ns);

            if (!success)
            {
                if (assertions.Count > 0 || root.SelectSingleNode("saml:EncryptedAssertion", ns) != null)
                {
                    f.Add(new[] { "SH-SAML-2", "SAML Profiles §4.1.4.2", "エラーの応答（" + statusCode.GetAttribute("Value") + "）に Assertion が在る" });
                }

                return f;
            }

            if (assertions.Count == 0)
            {
                f.Add(new[] { "SH-SAML-2", "SAML Profiles §4.1.4.2", "Success の応答に Assertion が無い" });
                return f;
            }

            // SH-SAML-3 発行者
            XmlElement respIssuer = root.SelectSingleNode("saml:Issuer", ns) as XmlElement;
            string issuer = (respIssuer == null) ? null : respIssuer.InnerText;

            if (respIssuer != null && !Saml2ResponseShape.IsEntityFormat(respIssuer))
            {
                f.Add(new[] { "SH-SAML-3", "SAML Profiles §4.1.4.2", "応答の Issuer の Format が entity でない（" + respIssuer.GetAttribute("Format") + "）" });
            }

            bool hasAuthnStatement = false;
            bool responseSigned = root.SelectSingleNode("ds:Signature", ns) != null;

            foreach (XmlElement a in assertions)
            {
                XmlElement ai = a.SelectSingleNode("saml:Issuer", ns) as XmlElement;

                if (ai == null || string.IsNullOrEmpty(ai.InnerText))
                {
                    f.Add(new[] { "SH-SAML-3", "SAML Profiles §4.1.4.2", "Assertion に Issuer が無い" });
                }
                else
                {
                    if (!Saml2ResponseShape.IsEntityFormat(ai))
                    {
                        f.Add(new[] { "SH-SAML-3", "SAML Profiles §4.1.4.2", "Assertion の Issuer の Format が entity でない（" + ai.GetAttribute("Format") + "）" });
                    }

                    if (issuer == null)
                    {
                        issuer = ai.InnerText;
                    }
                    else if (issuer != ai.InnerText)
                    {
                        f.Add(new[] { "SH-SAML-3", "SAML Profiles §4.1.4.2（Errata 05 の E26）", "発行者が揃っていない（" + issuer + " / " + ai.InnerText + "）" });
                    }
                }

                // SH-SAML-4 bearer の SubjectConfirmation
                bool bearerOk = false;

                foreach (XmlElement sc in a.SelectNodes("saml:Subject/saml:SubjectConfirmation", ns))
                {
                    if (sc.GetAttribute("Method") != MethodBearer)
                    {
                        continue;
                    }

                    XmlElement scd = sc.SelectSingleNode("saml:SubjectConfirmationData", ns) as XmlElement;

                    if (scd != null && scd.HasAttribute("Recipient") && scd.HasAttribute("NotOnOrAfter") && !scd.HasAttribute("NotBefore"))
                    {
                        bearerOk = true;
                    }
                }

                if (!bearerOk)
                {
                    f.Add(new[] { "SH-SAML-4", "SAML Profiles §4.1.4.2（Errata 05 の E26）",
                        "bearer の SubjectConfirmationData（Recipient・NotOnOrAfter が在り NotBefore が無い）が無い" });
                }

                // SH-SAML-5 AudienceRestriction
                XmlElement audience = a.SelectSingleNode("saml:Conditions/saml:AudienceRestriction/saml:Audience", ns) as XmlElement;

                if (audience == null || string.IsNullOrEmpty(audience.InnerText))
                {
                    f.Add(new[] { "SH-SAML-5", "SAML Profiles §4.1.4.2（Errata 05 の E26）", "AudienceRestriction/Audience が無い" });
                }

                if (a.SelectSingleNode("saml:AuthnStatement", ns) != null)
                {
                    hasAuthnStatement = true;
                }

                // SH-SAML-6 署名
                if (!responseSigned && a.SelectSingleNode("ds:Signature", ns) == null)
                {
                    f.Add(new[] { "SH-SAML-6", "SAML Profiles §4.1.3.5（Errata 05 の E93）", "Response も Assertion も署名されていない" });
                }
            }

            if (!hasAuthnStatement)
            {
                f.Add(new[] { "SH-SAML-5", "SAML Profiles §4.1.4.2（Errata 05 の E26）", "AuthnStatement が無い" });
            }

            // SH-SAML-7 署名した応答の Destination
            if (responseSigned && string.IsNullOrEmpty(root.GetAttribute("Destination")))
            {
                f.Add(new[] { "SH-SAML-7", "SAML Bindings §3.5.5.2", "署名した応答に Destination が無い" });
            }

            return f;
        }

        /// <summary>Issuer の Format が、省かれているか entity か</summary>
        private static bool IsEntityFormat(XmlElement issuer)
        {
            return !issuer.HasAttribute("Format") || issuer.GetAttribute("Format") == FormatEntity;
        }
    }
}
