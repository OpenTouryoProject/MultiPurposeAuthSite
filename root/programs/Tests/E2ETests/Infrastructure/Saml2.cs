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
//* クラス名        ：Saml2
//* クラス日本語名  ：SAML2 の要求を組み立て、応答を読む（テスト用）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/07  玄人 幸道         新規（#275）
//*  2026/10/11  玄人 幸道         FromRedirectQuery でSAMLRequestも読めるようにした（#286 の段階 3）
//*  2026/10/13  玄人 幸道         クエリ文字列の 1 つの値を差し替える口を追加（#293 の段階 4）
//*  2026/11/16  玄人 幸道         要求に Destination を入れる引数と、署名した Redirect のクエリを作る口を追加（#392）
//*  2026/11/17  玄人 幸道         SP の鍵で署名し、Destination を補う SignedRequestQuery を追加（IdP は署名の無い要求を断るようになった。#400）
//*  2026/12/01  玄人 幸道         POST の応答を、署名した Redirect Binding の応答のクエリに作り直す口と、IdP の署名鍵を読む口を追加（#450）
//*  2026/12/13  玄人 幸道         応答の 2 段目の状態コード（SecondLevelStatusCode）を読み、その値の定数を足した（SAML Core 3.2.2.2。OpenTouryo#794。#539）
//*  2026/12/30  玄人 幸道         XML の根の閉じタグの前にコメントを足して、展開した後の大きさを決める口（WithPaddingComment）を追加（OpenTouryo#863。#635）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// SAML2 の要求を組み立て、応答を読む（#275）。
    /// </summary>
    /// <remarks>
    /// **自己テストのボタンでは測れないものを測るために在る。**
    ///
    /// | 測れないもの | なぜ |
    /// |---|---|
    /// | `NameIDPolicy` の値ごとの違い | **ボタンは `Unspecified` 固定** |
    /// | ACS URL の不一致 | ボタンは登録値を送る |
    /// | 未登録の `Issuer` | 同上 |
    /// | 壊れた `SAMLRequest` | 同上 |
    ///
    /// **要求は署名して送る**（`SignedRequestQuery`。**IdP は署名を確かめられない要求を断る**。#400）。
    /// **以前は、`jwk_rsa_publickey` を登録していないクライアントの署名の無い要求を通していた**（「鍵がない場合は、通す」。#400 でやめた）。
    /// **E2E 専用の `TestClient_21` / `TestClient_22` は、`TestClient` と同じ鍵を登録している**（`KnownClients`）。
    ///
    /// **署名の無い要求を送れば、断られることを測れる**（`ToRedirectQuery`。`SA-5.4`・`RT-400.1`）。
    /// </remarks>
    public static class Saml2
    {
        #region 名前空間

        /// <summary>samlp（protocol）</summary>
        public const string UrnProtocol = "urn:oasis:names:tc:SAML:2.0:protocol";

        /// <summary>saml（assertion）</summary>
        public const string UrnAssertion = "urn:oasis:names:tc:SAML:2.0:assertion";

        /// <summary>HTTP-Redirect Binding</summary>
        public const string BindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

        /// <summary>HTTP-POST Binding</summary>
        public const string BindingPost = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

        /// <summary>NameIDFormat : unspecified</summary>
        public const string FormatUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

        /// <summary>NameIDFormat : emailAddress</summary>
        public const string FormatEmailAddress = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

        /// <summary>NameIDFormat : persistent</summary>
        public const string FormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

        /// <summary>StatusCode : Success</summary>
        public const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";

        /// <summary>StatusCode : Requester（要求側の誤り）</summary>
        public const string StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester";

        /// <summary>StatusCode : Responder（応答側の誤り）</summary>
        public const string StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder";

        /// <summary>2 段目の StatusCode : NoPassive（画面を出さずに認証できない。SAML Core 3.2.2.2。#539）</summary>
        public const string StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";

        /// <summary>2 段目の StatusCode : UnknownPrincipal（要求が名指しした利用者を認めない。SAML Core 3.2.2.2。#539）</summary>
        public const string StatusUnknownPrincipal = "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal";

        /// <summary>2 段目の StatusCode : InvalidNameIDPolicy（NameIDPolicy に応じられない。SAML Core 3.2.2.2。#539）</summary>
        public const string StatusInvalidNameIDPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";

        #endregion

        #region 要求を組み立てる

        /// <summary>AuthnRequest の XML を組み立てる（#275）</summary>
        /// <param name="id">ID（省略すると作る。応答の InResponseTo と照合できる）</param>
        /// <param name="issuer">Issuer（IdP は "http://" を外して client_id として扱う）</param>
        /// <param name="nameIdFormat">NameIDPolicy の Format（null なら要素を入れない）</param>
        /// <param name="protocolBinding">応答の受け取り方（null なら属性を入れない＝ IdP の既定は Redirect）</param>
        /// <param name="acsUrl">AssertionConsumerServiceURL（null なら属性を入れない＝登録値が使われる）</param>
        /// <param name="destination">Destination（null なら属性を入れない。#392）</param>
        /// <returns>XML</returns>
        /// <remarks>
        /// **Open棟梁 の `SAML2Const.RequestTemplate` と同じ形**にしてある。
        /// **XPath が絶対パス（`/samlp:AuthnRequest`）**なので、根の要素名と接頭辞を変えられない。
        /// </remarks>
        public static string BuildAuthnRequest(
            string id, string issuer,
            string nameIdFormat = FormatUnspecified,
            string protocolBinding = null, string acsUrl = null, string destination = null)
        {
            StringBuilder sb = new StringBuilder();

            sb.Append("<samlp:AuthnRequest");
            sb.Append(" Version=\"2.0\" ID=\"" + Xml(id) + "\"");
            sb.Append(" IssueInstant=\"" + DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") + "\"");

            if (protocolBinding != null)
            {
                sb.Append(" ProtocolBinding=\"" + Xml(protocolBinding) + "\"");
            }

            if (acsUrl != null)
            {
                sb.Append(" AssertionConsumerServiceURL=\"" + Xml(acsUrl) + "\"");
            }

            if (destination != null)
            {
                sb.Append(" Destination=\"" + Xml(destination) + "\"");
            }

            sb.Append(" xmlns:saml=\"" + UrnAssertion + "\"");
            sb.Append(" xmlns:samlp=\"" + UrnProtocol + "\">");
            sb.Append("<saml:Issuer>" + Xml(issuer) + "</saml:Issuer>");

            if (nameIdFormat != null)
            {
                sb.Append("<samlp:NameIDPolicy Format=\"" + Xml(nameIdFormat) + "\" />");
            }

            sb.Append("</samlp:AuthnRequest>");

            return sb.ToString();
        }

        /// <summary>HTTP-Redirect Binding の展開の上限（Open棟梁 の `SAML2Bindings.DefaultMaxInflatedSize`。OpenTouryo#863）</summary>
        public const int MaxInflatedSize = 262144;

        /// <summary>XML の根の閉じタグの前にコメントを足して、全体を指定の長さ（UTF-8 のバイト数）にする（#635）</summary>
        /// <param name="xml">XML（ASCII でない文字を含んでよい）</param>
        /// <param name="totalBytes">足した後の全体のバイト数（元の XML より長いこと）</param>
        /// <returns>コメントを足した XML</returns>
        /// <remarks>
        /// **同じ文字の並びは、DEFLATE でほとんど縮む**（512 KB でも 1 KB に満たない）ので、
        /// **URL の長さの上限に掛からずに、展開した後の大きさだけを決められる**（展開の上限を測る。OpenTouryo#863）。
        /// **コメントは要素の値を変えない**ので、読めれば、足す前と同じ要求・応答として扱われる（対照に使う）。
        /// </remarks>
        public static string WithPaddingComment(string xml, int totalBytes)
        {
            int at = xml.LastIndexOf("</", StringComparison.Ordinal);
            int padding = totalBytes - Encoding.UTF8.GetByteCount(xml) - "<!---->".Length;

            if (at <= 0 || padding <= 0)
            {
                throw new ArgumentException("根の閉じタグが無いか、指定の長さが元の XML より短い。", nameof(totalBytes));
            }

            string padded = xml.Substring(0, at) + "<!--" + new string('a', padding) + "-->" + xml.Substring(at);

            return padded;
        }

        /// <summary>ID を作る（SAML の ID は先頭が英字でなければならない）</summary>
        /// <returns>ID</returns>
        public static string NewId()
        {
            return "e2e" + Guid.NewGuid().ToString("N");
        }

        /// <summary>Redirect Binding のクエリ文字列にする（#275）</summary>
        /// <param name="xml">AuthnRequest の XML</param>
        /// <param name="relayState">RelayState（空なら付けない）</param>
        /// <returns>クエリ文字列（先頭に ? は付かない）</returns>
        /// <remarks>
        /// **DEFLATE（生。zlib のヘッダを付けない）→ base64 → URL 符号化**
        /// （SAML 2.0 Bindings 3.4.4.1）。
        /// **署名は付けない**（署名したクエリは `ToSignedRedirectQuery`。クラスの説明を参照）。
        /// </remarks>
        public static string ToRedirectQuery(string xml, string relayState = null)
        {
            string value = Uri.EscapeDataString(Convert.ToBase64String(Deflate(xml)));

            string query = "SAMLRequest=" + value;

            if (!string.IsNullOrEmpty(relayState))
            {
                query += "&RelayState=" + Uri.EscapeDataString(relayState);
            }

            return query;
        }

        /// <summary>Redirect Binding の、署名したクエリ文字列にする（#392）</summary>
        /// <param name="xml">AuthnRequest の XML</param>
        /// <param name="rsa">SP の秘密鍵（RSA）</param>
        /// <returns>クエリ文字列（`SAMLRequest`・`SigAlg`・`Signature`。先頭に ? は付かない）</returns>
        /// <remarks>
        /// **署名の対象は `SAMLRequest=…&amp;SigAlg=…`（送るままの URL 符号化した値）**、RSA-SHA256（SAML Bindings 3.4.4.1）。
        /// **実装側の部品は使わず、System.Security.Cryptography だけで組む**（`JwsSigner` と同じ考え）。
        /// </remarks>
        public static string ToSignedRedirectQuery(string xml, RSA rsa)
        {
            return Saml2.ToSignedRedirectQuery(xml, rsa, null);
        }

        /// <summary>Redirect Binding の、署名したクエリ文字列にする（RelayState を付ける版。#400）</summary>
        /// <param name="xml">AuthnRequest の XML</param>
        /// <param name="rsa">SP の秘密鍵（RSA）</param>
        /// <param name="relayState">RelayState（空なら付けない）</param>
        /// <returns>クエリ文字列（`SAMLRequest`・`RelayState`・`SigAlg`・`Signature`。先頭に ? は付かない）</returns>
        /// <remarks>**署名の対象は `SAMLRequest`・`RelayState`・`SigAlg` をこの順に並べたもの**（SAML Bindings 3.4.4.1）。</remarks>
        public static string ToSignedRedirectQuery(string xml, RSA rsa, string relayState)
        {
            string signedOctets = Saml2.ToRedirectQuery(xml, relayState)
                + "&SigAlg=" + Uri.EscapeDataString("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");

            byte[] signature = rsa.SignData(
                Encoding.ASCII.GetBytes(signedOctets), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            return signedOctets + "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(signature));
        }

        /// <summary>POST Binding の応答を、署名した Redirect Binding の応答のクエリ文字列に作り直す（#450）</summary>
        /// <param name="responseXml">応答の XML（POST の `SAMLResponse` を Base64 から戻したもの）</param>
        /// <param name="rsa">IdP の秘密鍵（RSA）</param>
        /// <param name="relayState">RelayState（空なら付けない）</param>
        /// <returns>クエリ文字列（`SAMLResponse`・`RelayState`・`SigAlg`・`Signature`。先頭に ? は付かない）</returns>
        /// <remarks>
        /// **#445 から、IdP は応答を POST だけで返す**ので、**SP の役の ACS が Redirect の応答（GET）を確かめる経路は、本物の IdP では通らない**
        /// （外部の上流が Redirect で返すときのために、ACS は GET も受ける）。**この経路を測るために、本物の POST の応答から作り直す。**
        ///
        /// - **XML の中の署名（`ds:Signature`）は外す**（SAML Bindings §3.4.4.1。Redirect で送る前に外さなければならない）
        /// - **DEFLATE → base64 → URL 符号化**し、**`SAMLResponse`・`RelayState`・`SigAlg` をこの順に並べたものを署名する**（同じ節。RSA-SHA256）
        /// - **中身（`InResponseTo`・`Audience`・`Destination` など）は、本物の応答のまま**である
        /// </remarks>
        public static string ToSignedRedirectResponseQuery(string responseXml, RSA rsa, string relayState)
        {
            string signedOctets = "SAMLResponse="
                + Uri.EscapeDataString(Convert.ToBase64String(Deflate(Saml2.RemoveXmlSignatures(responseXml))));

            if (!string.IsNullOrEmpty(relayState))
            {
                signedOctets += "&RelayState=" + Uri.EscapeDataString(relayState);
            }

            signedOctets += "&SigAlg=" + Uri.EscapeDataString("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");

            byte[] signature = rsa.SignData(
                Encoding.ASCII.GetBytes(signedOctets), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            return signedOctets + "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(signature));
        }

        /// <summary>XML の中の署名（`ds:Signature`）を、すべて外す（#450）</summary>
        /// <param name="xml">XML</param>
        /// <returns>署名を外した XML</returns>
        public static string RemoveXmlSignatures(string xml)
        {
            XmlDocument doc = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };
            doc.LoadXml(xml);

            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");

            foreach (XmlNode node in doc.SelectNodes("//ds:Signature", ns))
            {
                node.ParentNode.RemoveChild(node);
            }

            return doc.OuterXml;
        }

        /// <summary>IdP の署名鍵の証明書を読む（#450）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="pfxFileName">ファイル名（null なら、構成ファイルの `RsaPfxFilePath` そのもの。上流の鍵なら、同じフォルダの `SHA256RSA_Upstream.pfx`）</param>
        /// <returns>X509Certificate2（**呼ぶ側が Dispose する**）</returns>
        /// <remarks>
        /// **自己テストの ACS は、この配備の IdP の鍵（`RsaPfxFilePath`）で署名した応答を確かめる。**
        /// **ID 連携の ACS は、上流のコンテナの鍵（`SHA256RSA_Upstream.pfx`）で署名した応答を確かめる**（`container/E2E` の upstream が使う鍵。パスワードは同じ）。
        /// </remarks>
        public static X509Certificate2 LoadIdPCertificate(IdPClient client, string pfxFileName = null)
        {
            string path = client.Config.Get("RsaPfxFilePath");

            if (string.IsNullOrEmpty(path))
            {
                throw new InvalidOperationException("RsaPfxFilePath が構成ファイルにありません: " + client.Config.Path);
            }

            if (!string.IsNullOrEmpty(pfxFileName))
            {
                path = Path.Combine(Path.GetDirectoryName(path), pfxFileName);
            }

            return X509CertificateLoader.LoadPkcs12FromFile(
                path, client.Config.Get("RsaPfxPassword"), X509KeyStorageFlags.Exportable);
        }

        /// <summary>IdP の SAML2 の口の URL（要求の `Destination` に入れる値。#392・#400）</summary>
        /// <param name="client">IdPClient</param>
        /// <returns>URL</returns>
        public static string RequestEndpointOf(IdPClient client)
        {
            return client.Target.BaseUrl + "/saml2request";
        }

        /// <summary>要求を SP の鍵で署名し、Redirect Binding のクエリ文字列にする（#400）</summary>
        /// <param name="client">IdPClient</param>
        /// <param name="xml">AuthnRequest の XML（`BuildAuthnRequest`）</param>
        /// <param name="relayState">RelayState（空なら付けない）</param>
        /// <returns>クエリ文字列（先頭に ? は付かない）</returns>
        /// <remarks>
        /// **IdP は、署名を確かめられない要求を断る**（鍵を登録していない SP の要求を含む。#400）。
        /// **鍵は構成ファイルの `SpRp_RsaPfxFilePath`**（`TestClient`・`TestClient_21`・`_22` の `jwk_rsa_publickey` と対）。
        /// **`Destination` が無ければ、IdP の口の URL を補う**（署名した要求には要る。SAML Bindings 3.4.5.2。#392）。
        /// **`Destination` を測るテストは、`ToSignedRedirectQuery` で組み立てたまま送る**（`RequestDestinationCheckTests`）。
        /// </remarks>
        public static string SignedRequestQuery(IdPClient client, string xml, string relayState = null)
        {
            if (xml.IndexOf(" Destination=\"", StringComparison.Ordinal) < 0)
            {
                xml = xml.Replace("<samlp:AuthnRequest ",
                    "<samlp:AuthnRequest Destination=\"" + Xml(Saml2.RequestEndpointOf(client)) + "\" ");
            }

            using (X509Certificate2 cert = JwsSigner.LoadCertificate(client, "SpRp_RsaPfxFilePath", "SpRp_RsaPfxPassword"))
            using (RSA rsa = cert.GetRSAPrivateKey())
            {
                return Saml2.ToSignedRedirectQuery(xml, rsa, relayState);
            }
        }

        /// <summary>POST Binding の SAMLRequest の値にする（#275）</summary>
        /// <param name="xml">AuthnRequest の XML</param>
        /// <returns>base64</returns>
        /// <remarks>**POST Binding は圧縮しない**（SAML 2.0 Bindings 3.5.4）。</remarks>
        public static string ToPostValue(string xml)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));
        }

        #endregion

        #region 応答を読む

        /// <summary>POST Binding で返った SAMLResponse を XML に戻す</summary>
        /// <param name="value">base64</param>
        /// <returns>XML（戻せなければ null）</returns>
        public static string FromPostValue(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return null;
            }

            try
            {
                return Encoding.UTF8.GetString(Convert.FromBase64String(value));
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Redirect Binding のクエリ文字列から、SAMLResponse / SAMLRequest を XML に戻す。
        /// </summary>
        /// <param name="urlOrQuery">URL でもクエリ文字列でもよい</param>
        /// <param name="name">パラメタの名前（既定は `SAMLResponse`）</param>
        /// <returns>XML（戻せなければ null）</returns>
        /// <remarks>
        /// **`SAMLRequest` も同じ符号化である**（deflate ＋ base64）。
        /// **下流が送る `AuthnRequest` を読むのに使う**（#286 の段階 3）。
        /// </remarks>
        public static string FromRedirectQuery(string urlOrQuery, string name = "SAMLResponse")
        {
            string value = QueryValue(urlOrQuery, name);

            if (string.IsNullOrEmpty(value))
            {
                return null;
            }

            try
            {
                return Encoding.UTF8.GetString(Inflate(Convert.FromBase64String(value)));
            }
            catch
            {
                return null;
            }
        }

        /// <summary>クエリ文字列から 1 つの値を取る（#275）</summary>
        /// <param name="urlOrQuery">URL でもクエリ文字列でもよい</param>
        /// <param name="name">名前</param>
        /// <returns>値（無ければ null）</returns>
        public static string QueryValue(string urlOrQuery, string name)
        {
            if (string.IsNullOrEmpty(urlOrQuery))
            {
                return null;
            }

            string query = urlOrQuery;
            int q = query.IndexOf('?');

            if (q >= 0)
            {
                query = query.Substring(q + 1);
            }

            foreach (string pair in query.Split('&'))
            {
                int eq = pair.IndexOf('=');

                if (eq < 0)
                {
                    continue;
                }

                if (Uri.UnescapeDataString(pair.Substring(0, eq)) == name)
                {
                    return Uri.UnescapeDataString(pair.Substring(eq + 1).Replace("+", "%20"));
                }
            }

            return null;
        }

        /// <summary>クエリ文字列の 1 つの値を差し替える（#293 の段階 4）</summary>
        /// <param name="urlOrQuery">URL でもクエリ文字列でもよい</param>
        /// <param name="name">名前</param>
        /// <param name="value">新しい値（符号化していない値）</param>
        /// <returns>差し替えた URL / クエリ文字列（その名前が無ければ、そのまま返す）</returns>
        /// <remarks>
        /// **他のパラメタは 1 文字も触らない。**
        /// **Redirect Binding の署名は「受け取った符号のまま」で計算される**
        /// （SAML 2.0 Bindings 3.4.4.1）ので、**組み直すと、壊していない所まで変わる。**
        /// </remarks>
        public static string ReplaceQueryValue(string urlOrQuery, string name, string value)
        {
            if (string.IsNullOrEmpty(urlOrQuery))
            {
                return urlOrQuery;
            }

            int q = urlOrQuery.IndexOf('?');
            string head = (q < 0) ? "" : urlOrQuery.Substring(0, q + 1);
            string[] pairs = ((q < 0) ? urlOrQuery : urlOrQuery.Substring(q + 1)).Split('&');

            for (int i = 0; i < pairs.Length; i++)
            {
                int eq = pairs[i].IndexOf('=');

                if (eq < 0)
                {
                    continue;
                }

                if (Uri.UnescapeDataString(pairs[i].Substring(0, eq)) == name)
                {
                    pairs[i] = pairs[i].Substring(0, eq + 1) + Uri.EscapeDataString(value);
                }
            }

            return head + string.Join("&", pairs);
        }

        /// <summary>応答の XML から、よく見る値を読む（#275）</summary>
        /// <param name="xml">XML</param>
        /// <returns>Saml2Response（読めなければ null）</returns>
        public static Saml2Response ReadResponse(string xml)
        {
            if (string.IsNullOrEmpty(xml))
            {
                return null;
            }

            XmlDocument doc = new XmlDocument();
            doc.PreserveWhitespace = false;

            try
            {
                doc.LoadXml(xml);
            }
            catch
            {
                return null;
            }

            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("samlp", UrnProtocol);
            ns.AddNamespace("saml", UrnAssertion);

            return new Saml2Response()
            {
                Xml = xml,
                StatusCode = Attr(doc, ns, "/samlp:Response/samlp:Status/samlp:StatusCode", "Value"),
                SecondLevelStatusCode = Attr(doc, ns, "/samlp:Response/samlp:Status/samlp:StatusCode/samlp:StatusCode", "Value"),
                Destination = Attr(doc, ns, "/samlp:Response", "Destination"),
                InResponseTo = Attr(doc, ns, "/samlp:Response", "InResponseTo"),
                Issuer = Text(doc, ns, "/samlp:Response/saml:Issuer"),
                NameId = Text(doc, ns, "/samlp:Response/saml:Assertion/saml:Subject/saml:NameID"),
                NameIdFormat = Attr(doc, ns,
                    "/samlp:Response/saml:Assertion/saml:Subject/saml:NameID", "Format"),
                Audience = Text(doc, ns,
                    "/samlp:Response/saml:Assertion/saml:Conditions"
                    + "/saml:AudienceRestriction/saml:Audience"),
                Recipient = Attr(doc, ns,
                    "/samlp:Response/saml:Assertion/saml:Subject/saml:SubjectConfirmation"
                    + "/saml:SubjectConfirmationData", "Recipient"),
                NotOnOrAfter = Attr(doc, ns,
                    "/samlp:Response/saml:Assertion/saml:Conditions", "NotOnOrAfter"),
                HasAssertion = (doc.SelectSingleNode(
                    "/samlp:Response/saml:Assertion", ns) != null),
                HasSignature = (doc.SelectSingleNode("//*[local-name()='SignatureValue']") != null),
                Attributes = Saml2.ReadAttributes(doc, ns)
            };
        }

        /// <summary>
        /// アサーションの `AttributeStatement` を読む（#286 の段階 4）。
        /// </summary>
        /// <param name="doc">応答の XmlDocument</param>
        /// <param name="ns">XmlNamespaceManager</param>
        /// <returns>
        /// 属性（鍵は `Name`。値は最初の `AttributeValue`）。
        /// **無ければ空の辞書**（null は返さない）。
        /// </returns>
        /// <remarks>
        /// **`Name` だけを鍵にする**（`FriendlyName` は別に持つ）。
        /// **出す側が何を名乗っているかを測る**ので、
        /// **製品側（Open棟梁 の `SAML2Attributes.Read`）のような別名の解決はしない。**
        /// </remarks>
        private static Dictionary<string, string> ReadAttributes(
            XmlDocument doc, XmlNamespaceManager ns)
        {
            Dictionary<string, string> ret = new Dictionary<string, string>();

            XmlNodeList attributes = doc.SelectNodes(
                "/samlp:Response/saml:Assertion/saml:AttributeStatement/saml:Attribute", ns);

            if (attributes == null)
            {
                return ret;
            }

            foreach (XmlNode attr in attributes)
            {
                string name = Saml2.NodeAttr(attr, "Name");
                XmlNode value = attr.SelectSingleNode("saml:AttributeValue", ns);

                if (string.IsNullOrEmpty(name) || value == null || ret.ContainsKey(name))
                {
                    continue;
                }

                ret.Add(name, value.InnerText);
            }

            return ret;
        }

        /// <summary>
        /// アサーションの属性の `FriendlyName` と `NameFormat` を読む（#286 の段階 4）。
        /// </summary>
        /// <param name="xml">応答の XML</param>
        /// <param name="name">属性の `Name`</param>
        /// <param name="friendlyName">out FriendlyName（無ければ空）</param>
        /// <param name="nameFormat">out NameFormat（同上）</param>
        /// <returns>その `Name` の属性が在れば true</returns>
        public static bool TryReadAttributeNames(
            string xml, string name, out string friendlyName, out string nameFormat)
        {
            friendlyName = "";
            nameFormat = "";

            if (string.IsNullOrEmpty(xml))
            {
                return false;
            }

            XmlDocument doc = new XmlDocument();
            doc.PreserveWhitespace = false;

            try
            {
                doc.LoadXml(xml);
            }
            catch
            {
                return false;
            }

            XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("samlp", UrnProtocol);
            ns.AddNamespace("saml", UrnAssertion);

            XmlNode attr = doc.SelectSingleNode(
                "/samlp:Response/saml:Assertion/saml:AttributeStatement"
                + "/saml:Attribute[@Name='" + name + "']", ns);

            if (attr == null)
            {
                return false;
            }

            friendlyName = Saml2.NodeAttr(attr, "FriendlyName");
            nameFormat = Saml2.NodeAttr(attr, "NameFormat");

            return true;
        }

        /// <summary>XML の属性値を読む（無ければ空）</summary>
        /// <param name="node">XmlNode</param>
        /// <param name="name">属性の名前</param>
        /// <returns>値</returns>
        private static string NodeAttr(XmlNode node, string name)
        {
            if (node == null || node.Attributes == null)
            {
                return "";
            }

            XmlNode attr = node.Attributes[name];

            return (attr == null) ? "" : attr.Value;
        }

        #endregion

        #region 補助

        /// <summary>XML の属性値として安全にする</summary>
        /// <param name="value">値</param>
        /// <returns>符号化した値</returns>
        private static string Xml(string value)
        {
            if (value == null)
            {
                return "";
            }

            return value
                .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;")
                .Replace("\"", "&quot;").Replace("'", "&apos;");
        }

        /// <summary>DEFLATE（生）</summary>
        /// <param name="text">文字列</param>
        /// <returns>byte[]</returns>
        private static byte[] Deflate(string text)
        {
            byte[] raw = Encoding.UTF8.GetBytes(text);

            using (MemoryStream ms = new MemoryStream())
            {
                using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true))
                {
                    ds.Write(raw, 0, raw.Length);
                }

                return ms.ToArray();
            }
        }

        /// <summary>INFLATE（生）</summary>
        /// <param name="bytes">byte[]</param>
        /// <returns>byte[]</returns>
        private static byte[] Inflate(byte[] bytes)
        {
            using (MemoryStream src = new MemoryStream(bytes))
            using (DeflateStream ds = new DeflateStream(src, CompressionMode.Decompress))
            using (MemoryStream dst = new MemoryStream())
            {
                ds.CopyTo(dst);
                return dst.ToArray();
            }
        }

        /// <summary>XPath で属性を読む</summary>
        /// <param name="doc">XmlDocument</param>
        /// <param name="ns">XmlNamespaceManager</param>
        /// <param name="xpath">XPath</param>
        /// <param name="name">属性名</param>
        /// <returns>値（無ければ空）</returns>
        private static string Attr(
            XmlDocument doc, XmlNamespaceManager ns, string xpath, string name)
        {
            XmlNode node = doc.SelectSingleNode(xpath, ns);

            if (node == null || node.Attributes == null || node.Attributes[name] == null)
            {
                return "";
            }

            return node.Attributes[name].Value;
        }

        /// <summary>XPath で要素の値を読む</summary>
        /// <param name="doc">XmlDocument</param>
        /// <param name="ns">XmlNamespaceManager</param>
        /// <param name="xpath">XPath</param>
        /// <returns>値（無ければ空）</returns>
        private static string Text(XmlDocument doc, XmlNamespaceManager ns, string xpath)
        {
            XmlNode node = doc.SelectSingleNode(xpath, ns);
            return (node == null) ? "" : node.InnerText;
        }

        #endregion
    }

    /// <summary>SAML2 の応答から読んだ値（#275）</summary>
    /// <remarks>**NameID は利用者を指す値**なので、**報告に出すときは扱いに注意する。**</remarks>
    public sealed class Saml2Response
    {
        /// <summary>応答の XML</summary>
        public string Xml { get; set; }

        /// <summary>StatusCode（urn の全体）</summary>
        public string StatusCode { get; set; }

        /// <summary>2 段目の StatusCode（urn の全体。無ければ null か空。#539）</summary>
        public string SecondLevelStatusCode { get; set; }

        /// <summary>Destination（応答の宛先）</summary>
        public string Destination { get; set; }

        /// <summary>InResponseTo（要求の ID）</summary>
        public string InResponseTo { get; set; }

        /// <summary>Issuer</summary>
        public string Issuer { get; set; }

        /// <summary>NameID</summary>
        public string NameId { get; set; }

        /// <summary>NameID の Format</summary>
        public string NameIdFormat { get; set; }

        /// <summary>Audience</summary>
        public string Audience { get; set; }

        /// <summary>Recipient（SubjectConfirmationData）</summary>
        public string Recipient { get; set; }

        /// <summary>NotOnOrAfter（Conditions）</summary>
        public string NotOnOrAfter { get; set; }

        /// <summary>Assertion を含むか</summary>
        public bool HasAssertion { get; set; }

        /// <summary>XML の中に署名（SignatureValue）があるか</summary>
        public bool HasSignature { get; set; }

        /// <summary>アサーションの属性（#286 の段階 4。鍵は `Name`。無ければ空）</summary>
        public Dictionary<string, string> Attributes { get; set; }

        /// <summary>属性を 1 つ読む（無ければ空）</summary>
        /// <param name="name">属性の `Name`</param>
        /// <returns>値</returns>
        public string Attribute(string name)
        {
            if (this.Attributes == null)
            {
                return "";
            }

            string value = "";

            return this.Attributes.TryGetValue(name, out value) ? value : "";
        }

        /// <summary>成功の応答か</summary>
        public bool IsSuccess
        {
            get { return this.StatusCode == Saml2.StatusSuccess; }
        }

        /// <summary>診断用の 1 行（**NameID は出さない**）</summary>
        /// <returns>string</returns>
        public override string ToString()
        {
            return "StatusCode=" + (string.IsNullOrEmpty(this.StatusCode) ? "(無し)" : this.StatusCode)
                + " / Destination=" + (string.IsNullOrEmpty(this.Destination) ? "(無し)" : this.Destination)
                + " / Assertion=" + (this.HasAssertion ? "有り" : "無し");
        }
    }
}
