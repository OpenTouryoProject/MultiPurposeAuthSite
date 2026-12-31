//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：CmnEndpoints
//* クラス日本語名  ：CmnEndpoints（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2019/06/03  西野 大介         新規
//*  2020/01/07  西野 大介         PPID対応実施
//*  2026/10/07  玄人 幸道         ACS URL の不一致を登録値へのエラー応答にした（#276）
//*  2026/10/07  玄人 幸道         アサーションの有効期限の単位を直した（分→秒。#276）
//*  2026/10/07  玄人 幸道         エラー応答にAssertionを組み込まないようにした（#278）
//*  2026/10/12  玄人 幸道         アサーションにAttributeStatementを足した（#286 の段階 4）
//*  2026/11/16  玄人 幸道         要求の ID は NCName の形だけを使うようにした（#390）
//*  2026/11/16  玄人 幸道         NameID に埋め込めない文字を含む値なら、アサーションを作らないようにした（#390）
//*  2026/11/16  玄人 幸道         要求の Destination を受けた口の URL と照合し、合わなければ捨てるようにした（#392）
//*  2026/11/17  玄人 幸道         応答の Audience を、ACS の URL から SP の entityID（要求の Issuer）にした（SAML Profiles §4.1.4.2。OpenTouryo#693。#389）
//*  2026/11/17  玄人 幸道         鍵を登録していない SP の、署名の無い要求を断るようにした（メタデータの WantAuthnRequestsSigned=true と揃えた。#400）
//*  2026/11/20  玄人 幸道         部品が値を DOM の API で入れるようになったこと（OpenTouryo#700）を、#390 の確かめのコメントに書いた。振る舞いは変えていない（#412）
//*  2026/11/30  玄人 幸道         応答を、要求の ProtocolBinding によらず HTTP-POST だけで返すようにした（SAML Profiles §4.1.2 の手順 5。#445）
//*  2026/12/04  玄人 幸道         ACS URL の登録を n 件にし、要求の ACS URL が登録値のどれかと完全一致すればそこへ、無ければ先頭へ返すようにした（#463）
//*  2026/12/09  玄人 幸道         NameIDPolicy の無い要求は unspecified として扱うことを、コメントに書いた（OpenTouryo#763。#510）
//*  2026/12/13  玄人 幸道         要求の ForceAuthn・IsPassive を読む IsForceAuthn・IsPassive を足した（SAML Core 3.4.1。#535）
//*  2026/12/13  玄人 幸道         要求の Subject を読み、今の利用者と強く一致しなければ Requester のエラー応答にした（SAML Core 3.4.1.4・SAML Profiles §4.1.4.1。#537）
//*  2026/12/13  玄人 幸道         受けられない NameIDPolicy の形式（知らない形式・encrypted・transient）を unspecified に倒さず、Requester のエラー応答にした（SAML Core 3.4.1.1。#538）
//*  2026/12/13  玄人 幸道         エラーの応答に 2 段目の状態コードを入れる（受けられない NameIDPolicy は InvalidNameIDPolicy、要求の Subject の不一致は UnknownPrincipal、呼び出し側が渡す NoPassive。SAML Core 3.2.2.2・3.4.1.1・3.4.1.4。OpenTouryo#794。#539）
//*  2026/12/29  玄人 幸道         返す先（ACS URL）が http・https の絶対 URI でなければ、応答を返さないようにした（自動送信の form の action に擬似スキームを出さない。#625）
//*  2026/12/31  玄人 幸道         読めない要求（要求の XML が無い）では、応答を作らずに null を返し、例外を起こさないようにした。その操作ログの行を組み立てる UnreadableRequestTrace を足した（#636）
//**********************************************************************************

#if NETFX
using MultiPurposeAuthSite.Entity;
#else
//
#endif

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;
using MultiPurposeAuthSite.Util;
using MultiPurposeAuthSite.Util.Sts;
using Sts = MultiPurposeAuthSite.Extensions.Sts;

using System;
using System.Collections.Generic;
using System.Xml;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;
using Touryo.Infrastructure.Public.Str;
using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.Security.Jwt;

namespace MultiPurposeAuthSite.SamlProviders
{
    /// <summary>CmnEndpoints</summary>
    public class CmnEndpoints
    {
        /// <summary>IdP の役で、読めない要求を受けたときの操作ログの行の先頭（#636）</summary>
        public const string UnreadableRequestMessage = "The SAML2 request could not be read, so no response is returned.";

        /// <summary>IdP の役で、読めない要求（展開・解析できない、要求の XML が無い）を受けたときの、操作ログの行（#636）</summary>
        /// <param name="samlRequest">受けた `SAMLRequest` の値（Redirect はクエリの値、POST は本文の値。符号化を戻したもの。無ければ null）</param>
        /// <returns>操作ログの行</returns>
        /// <remarks>
        /// **読めない要求は、応答を返す先（Issuer の登録の ACS URL）が決まらない**ので、SP へ応答を返さず、エラー画面にする。
        /// **以前は、応答を作る処理（`CreateSamlResponse`）に要求の XML が無いまま入り、`NullReferenceException` を `catch` で受けてエラー画面にしていた**ので、
        /// 操作ログに「SAML2 のエラー応答を作れなかった」が出て、**本当に作れなかった場合と見分けられなかった**（#636）。
        ///
        /// - **E2E が、どの要求の行かを、指紋で引く**（読めない要求には ID が無い。通しでは、同時に走るテストの行が混ざる）
        /// - **指紋は、受けた値の SHA-256 の先頭 16 文字（16 進）**（`RequestFingerprintOf`）。**値そのものは書かない**（外から来た値。大きさの上限も無い）
        /// - **文言は地域化しない**（E2E が読む）
        /// </remarks>
        public static string UnreadableRequestTrace(string samlRequest)
        {
            return CmnEndpoints.UnreadableRequestMessage + " [request: " + CmnEndpoints.RequestFingerprintOf(samlRequest) + "]";
        }

        /// <summary>受けた `SAMLRequest` の値の指紋（UTF-8 の SHA-256 の先頭 16 文字。小文字の 16 進。#636）</summary>
        /// <param name="samlRequest">受けた `SAMLRequest` の値（null は空として扱う）</param>
        /// <returns>指紋</returns>
        public static string RequestFingerprintOf(string samlRequest)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(samlRequest ?? ""));
                System.Text.StringBuilder sb = new System.Text.StringBuilder();

                for (int i = 0; i < 8; i++)
                {
                    sb.Append(hash[i].ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
                }

                return sb.ToString();
            }
        }

        /// <summary>VerifySamlRequest</summary>
        /// <param name="queryString">string（Redirect Binding のときのクエリ文字列。POST なら空）</param>
        /// <param name="samlRequest">string（POST Binding のときの SAMLRequest）</param>
        /// <param name="iss">out string（要求の Issuer。この製品では client_id）</param>
        /// <param name="inResponseTo">out string（要求の ID。NCName の形でなければ空文字。#390）</param>
        /// <param name="samlRequest2">out XmlDocument（要求。読めなければ null）</param>
        /// <param name="discard">
        /// out bool（**要求を捨てる**か。`Destination` が受けた口と合わない・署名した要求に無い。#392）。
        /// **true なら、SP へ応答を返さず、エラー画面にする**（SAML Core 3.2.1「the request MUST be discarded」）
        /// </param>
        /// <returns>検証できたか</returns>
        /// <remarks>
        /// **検証は Open棟梁 の `SAML2Client.VerifyRequest`**（署名と XML の構造。#294）。
        /// **鍵は、要求の Issuer（＝ client_id）の登録から引く。**
        ///
        /// **署名を確かめられない要求は断る**（鍵を登録していない SP の要求を含む。#400）。
        /// **以前は、鍵が無い SP の要求を、署名を確かめずに通していた**（この製品の決め。Open棟梁 #634 の補足 3-5）。
        /// **メタデータは `WantAuthnRequestsSigned="true"` を広告している**（Open棟梁 の部品が固定で埋め込む）ので、振る舞いを揃えた。
        /// **設定で以前の受け方に戻す分岐は作らない**（#400 で決めた）。断った要求には、登録済みの ACS URL へ Requester のエラー応答を返す（呼び出し側）。
        ///
        /// **`Destination` は、ここで照合する**（Open棟梁 の `VerifyRequest` は見ない。#392）。
        /// </remarks>
        public static bool VerifySamlRequest(
            string queryString, string samlRequest,
            out string iss, out string inResponseTo, out XmlDocument samlRequest2, out bool discard)
        {
            bool hasNoKey = false;
            discard = false;

            bool verified = SAML2Client.VerifyRequest(queryString, samlRequest,
                requestIss =>
                {
                    RSA rsa = CmnEndpoints.RsaOf(CmnEndpoints.ClientIdOf(requestIss));
                    hasNoKey = (rsa == null);
                    return hasNoKey ? null : new RSA[] { rsa };
                },
                out iss, out inResponseTo, out samlRequest2);

            // **署名を検証できたか**（鍵が無くて通す要求は、署名を確かめていない）。
            bool signatureVerified = verified;

            // - iss : 当該IdP/Stsの仕様（client_idを流用するので）
            iss = CmnEndpoints.ClientIdOf(iss);

            // **Destination の照合**（#392）
            //   - **在れば、受けた口の URL と一致すること**（SAML Core 3.2.1。署名の有無によらない）
            //   - **署名を検証できた要求には、在ること**（SAML Bindings 3.4.5.2・3.5.5.2）
            //   **合わなければ、要求を捨てる**（SP へ応答を返さない。3.2.1「MUST be discarded」）。
            if (samlRequest2 != null && samlRequest2.DocumentElement != null)
            {
                XmlElement root = samlRequest2.DocumentElement;
                bool hasDestination = root.HasAttribute(SAML2Const.AttrDestination);

                if ((hasDestination && root.GetAttribute(SAML2Const.AttrDestination) != CmnEndpoints.Saml2RequestUrl)
                    || (!hasDestination && signatureVerified))
                {
                    Logging.MyOperationTrace(string.Format(
                        "SAML2 request was discarded: the Destination {0} (Issuer: {1}).",
                        hasDestination ? "does not match the SAML2 endpoint" : "is missing in the signed request",
                        LogSanitizer.Sanitize(iss)));

                    discard = true;
                    return false;
                }
            }

            if (!verified && hasNoKey)
            {
                // **鍵が無い SP の要求は、署名を確かめられないので断る**（#400。以前は通していた）。
                //   **署名の検証の失敗と見分けられるよう、別に残す。**
                Logging.MyOperationTrace(string.Format(
                    "SAML2 request was refused: no key is registered to verify the signature (Issuer: {0}).",
                    LogSanitizer.Sanitize(iss)));
            }

            // **要求の ID は、xs:ID（NCName）の形のものだけを使う**（SAML Core 1.3.4。#390）。
            //   **ID は送る側が決める値で、署名の検証より前に取り出される。**
            //   **この値は、IdP が署名する応答の InResponseTo に入る**（成功の応答にも、エラー応答にも）。
            //   **形の合わない値は、検証の失敗として扱い、応答にも使わない**（空なら、部品は InResponseTo の属性を付けない。OpenTouryo#700）。
            //   **以前は、Open棟梁 の部品が値を文字列の置換で応答に埋め込んでいた**ので、応答の構造を変えられた。
            //   **部品は DOM の API で入れるようになった**（OpenTouryo#700。#412）が、**xs:ID の形でない値を InResponseTo に返さない**ために残す。
            if (!CmnEndpoints.IsNCName(inResponseTo))
            {
                // **署名の検証の失敗と見分けられるよう、別に残す**（値は書かない）。
                Logging.MyOperationTrace(string.Format(
                    "SAML2 request was refused: the ID is not an NCName (Issuer: {0}).",
                    LogSanitizer.Sanitize(iss)));

                inResponseTo = "";
                verified = false;
            }

            return verified;
        }

        /// <summary>要求の `ForceAuthn` が true か（#535）</summary>
        /// <param name="samlRequest">XmlDocument（読めていなければ null）</param>
        /// <returns>true か</returns>
        /// <remarks>
        /// **`ForceAuthn` は xs:boolean**（`true`・`1` が真。前後の空白は落とす）。**無ければ false**（SAML Core 3.4.1）。
        /// **Open棟梁 の部品には、読む口が無い**ので、要求の根の要素から読む。
        /// </remarks>
        public static bool IsForceAuthn(XmlDocument samlRequest)
        {
            return CmnEndpoints.IsTrueAttribute(samlRequest, "ForceAuthn");
        }

        /// <summary>要求の `IsPassive` が true か（#535）</summary>
        /// <param name="samlRequest">XmlDocument（読めていなければ null）</param>
        /// <returns>true か</returns>
        /// <remarks>
        /// **true なら、画面を出して利用者とやり取りしてはならない**（SAML Core 3.4.1）。**画面を出さずに認証できない**（未サインイン・`ForceAuthn` も true）**なら、エラーの応答を返す**（#536。コントローラが読む）。
        /// </remarks>
        public static bool IsPassive(XmlDocument samlRequest)
        {
            return CmnEndpoints.IsTrueAttribute(samlRequest, "IsPassive");
        }

        /// <summary>要求の根の要素の xs:boolean の属性が true か</summary>
        /// <param name="samlRequest">XmlDocument（読めていなければ null）</param>
        /// <param name="name">属性の名前</param>
        /// <returns>true か（`true`・`1`。前後の空白は落とす。無ければ false）</returns>
        private static bool IsTrueAttribute(XmlDocument samlRequest, string name)
        {
            XmlElement root = (samlRequest != null) ? samlRequest.DocumentElement : null;
            if (root == null || !root.HasAttribute(name)) return false;

            string value = root.GetAttribute(name).Trim();
            return value == "true" || value == "1";
        }

        /// <summary>レスポンス作成</summary>
        /// <param name="identity">ClaimsIdentity</param>
        /// <param name="authnContextClassRef">SAML2Enum.AuthnContextClassRef</param>
        /// <param name="statusCode">SAML2Enum.StatusCode</param>
        /// <param name="iss">string ※ Requestのissを指定</param>
        /// <param name="relayState">string</param>
        /// <param name="inResponseTo">string</param>
        /// <param name="rtnUrl">out string</param>
        /// <param name="samlResponse">out string</param>
        /// <param name="queryString">out string（**常に空**。応答を HTTP-Redirect で返さなくなったため。#445）</param>
        /// <param name="samlRequest">XmlDocument</param>
        /// <param name="samlNsMgr">XmlNamespaceManager</param>
        /// <param name="hashAlgorithmName">HashAlgorithmName</param>
        /// <param name="secondLevelStatusCode">
        /// SAML2Enum.SecondLevelStatusCode?（`statusCode` の 2 段目。null なら書かない。#539）。
        /// **ここで状態コードを替えたら、2 段目もここで決め直す**（替えた理由の値か、無し）。**Success なら書かない。**
        /// </param>
        /// <returns>
        /// SAML2Enum.ProtocolBinding（返す先のバインディング。**`HttpPost` だけ**。#445）。
        /// **null は「応答を返す先が決まらない」**ことを表す（#276）。
        /// </returns>
        public static SAML2Enum.ProtocolBinding? CreateSamlResponse(
            ClaimsIdentity identity,
            SAML2Enum.AuthnContextClassRef authnContextClassRef,
            SAML2Enum.StatusCode statusCode,
            string iss, string relayState, string inResponseTo,
            out string rtnUrl, out string samlResponse, out string queryString,
            XmlDocument samlRequest, XmlNamespaceManager samlNsMgr,
            HashAlgorithmName? hashAlgorithmName = null, // 既定値の変更 SHA1 → SHA256
            SAML2Enum.SecondLevelStatusCode? secondLevelStatusCode = null)
        {
            string nameIdPolicy = "";

            //  **2 段目の状態コード**（SAML Core 3.2.2.2。任意。OpenTouryo#794 で部品が書けるようになった。#539）。
            //    **以前は、部品が 1 段しか書けず、最上位（Requester・Responder）だけを返していた**（#536〜#538）。
            SAML2Enum.SecondLevelStatusCode? secondLevel = secondLevelStatusCode;

            rtnUrl = "";
            samlResponse = "";
            queryString = "";

            //  **要求の XML が無ければ（読めない要求）、応答を返す先が決まらない**ので、応答しない（null。呼び出し側はエラー画面にする）。
            //    **以前は、このまま下で `NullReferenceException` になり、呼び出し側の `catch` がエラー画面にしていた**（#636）。
            if (samlRequest == null || samlNsMgr == null)
            {
                return null;
            }

            // DigitalSignX509
            HashAlgorithmName han = hashAlgorithmName ?? HashAlgorithmName.SHA256;
            DigitalSignX509 dsX509 = new DigitalSignX509(CmnServerParams.RsaPfxFilePath, CmnServerParams.RsaPfxPassword, han);

            // rtnUrl
            //  **返す先は、常に事前登録の値である**（#276）。
            //    **要求に書かれた ACS URL は、登録値との照合にしか使わない。**
            //    （要求の値をそのまま使うと、任意の URL へアサーションを飛ばせられる。）
            //  **登録は n 件を持てる**（空白区切り。#463）。**要求に ACS URL が無ければ、既定の値（先頭）へ返す。**
            //    **在れば、登録値のどれかと完全一致したときだけ、その値へ返す**（SAML Core 2.0 §3.4.1。
            //    `AssertionConsumerServiceIndex` での指定は受けない）。**以前は 1 本だけだった。**
            string temp1 = SAML2Bindings.GetAssertionConsumerServiceURLInRequest(samlRequest, samlNsMgr);
            string[] registered = Helper.GetInstance().GetAssertionConsumerServiceURLs(iss);

            if (registered.Length == 0)
            {
                // **事前登録が無い**（iss が未登録、または ACS URL を登録していない）。
                //   **応答を返す先が決まらないので、応答しない**（SAML Core 3.2.1）。
                return null;
            }

            string temp2 = registered[0]; // 既定の値（先頭）

            if (!string.IsNullOrEmpty(temp1))
            {
                // **照合は、記号のままの登録値との完全一致**（序数。大文字小文字も区別する）。
                string matched = Array.Find(registered, u => string.Equals(u, temp1, StringComparison.Ordinal));

                if (matched != null)
                {
                    temp2 = matched;
                }
                else
                {
                    // **要求の ACS URL が、どの登録値とも違う。**
                    //   **既定の登録値へ Requester のエラー応答を返す。**
                    //
                    //   **以前は null を返していた**が、**呼び出し側は
                    //   `== HttpRedirect` で分岐していた**ので、
                    //   **null が POST 側に落ち、action も SAMLResponse も空の
                    //   自動送信フォームが返っていた**（#276）。
                    //   **2 段目は書かない**（呼び出し側が渡した値は、別の理由のもの。#539）。
                    statusCode = SAML2Enum.StatusCode.Requester;
                    secondLevel = null;
                }
            }

            rtnUrl = temp2; // 事前登録の値（要求の値は使わない。#276）

            // 事前登録されている。
            if (rtnUrl.ToLower() == Const.TestSelfSaml)
            {
                // Authorization Codeグラント種別のテスト用のセルフRedirectエンドポイント
                rtnUrl = Config.OAuth2ClientEndpointsRootURI + Config.Saml2ResponseEndpoint;
            }

            //  **返す先は、http・https の絶対 URI だけ**（#625）。
            //    **応答は、返す先を `<form action>` に出して自動で送る画面で返す**（`PostBinding.cshtml`）ので、
            //    **`javascript:` などの擬似スキームは、送ったところで IdP のオリジンのスクリプトとして動く**。
            //    **登録の画面は #625 で http・https に絞った**が、**設定ファイルのクライアントと、前からある登録は画面を通らない**ので、ここでも見る。
            //    **返す先が決まらないものとして扱う**（null。呼び出し側はエラー画面にする）。**OIDC の form_post も同じ**（#433）。
            if (!UriOperator.TryCreateAbsoluteUri(rtnUrl, out Uri _, Uri.UriSchemeHttp, Uri.UriSchemeHttps))
            {
                rtnUrl = "";
                return null;
            }

            // NameIDPolicyFormat
            //  **`NameIDPolicy` は任意の要素**（SAML Core 3.4.1）。**無ければ、部品は空文字を返し、下で `Unspecified` にする**（#510）。
            //    **以前は、Open棟梁 の部品（`SAML2Bindings.VerifyByXPath`）が必須にしており、無い要求は検証で断られていた**（OpenTouryo#763 で任意になった。`RT-510.1`）。
            nameIdPolicy = SAML2Bindings.GetNameIDPolicyFormatInRequest(samlRequest, samlNsMgr);
            
            // 文字列から配列に変換
            SAML2Enum.NameIDFormat? nameIDFormat = null;
            SAML2Enum.StringToEnum(nameIdPolicy, out nameIDFormat);

            //  **受けられない形式は、エラーの応答にする**（#538。SAML Core 3.4.1.1：中身を理解できない・受けられないなら、エラーの `Status` の応答を返さなければならない）。
            //    **受けるのは unspecified・emailAddress・persistent だけ**（`PPIDExtension.GetSubForSAML2` が作れる形式）。当たるのは次の 3 つ。
            //    - **知らない形式**（部品の `StringToEnum` が読めない。**以前は unspecified に倒して Success を返していた**）
            //    - **encrypted**（Assertion に `EncryptedID` を入れなければならない（同じ節の MUST）が、作れない。**以前は平文の unspecified で返していた**）
            //    - **transient**（使い捨ての識別子を作れない。**以前は、OIDC と同じ変わらない `sub` を、transient の形式として返していた**）
            //    **状態コードは Requester、2 段目は `InvalidNameIDPolicy`**（3.4.1.1 の MAY。**#538 では、Open棟梁 の部品が書けず Requester だけだった**。OpenTouryo#794。#539）。
            //    **`NameIDPolicy` や `Format` の無い要求は、今までどおり**（下で unspecified か名指しの形式。#510・#537）。
            bool unacceptableNameIdPolicy = !string.IsNullOrEmpty(nameIdPolicy)
                && (!nameIDFormat.HasValue || nameIDFormat.Value == SAML2Enum.NameIDFormat.Transient);

            if (unacceptableNameIdPolicy)
            {
                nameIDFormat = null;

                if (statusCode == SAML2Enum.StatusCode.Success)
                {
                    Logging.MyOperationTrace(string.Format(
                        "SAML2 response was not issued: the NameIDPolicy Format ({0}) is not acceptable (client_id: {1}).",
                        LogSanitizer.Sanitize(nameIdPolicy, Const.LogDetailMaxLength), LogSanitizer.Sanitize(iss)));

                    statusCode = SAML2Enum.StatusCode.Requester;
                    secondLevel = SAML2Enum.SecondLevelStatusCode.InvalidNameIDPolicy;
                }
            }

            // **要求の `Subject`**（#537）。**在れば、応答の Assertion の `Subject` は、それと強く一致しなければならない**（SAML Core 3.4.1.4・3.3.4）。
            //   **以前は読んでおらず、別の利用者を名指しした要求にも、今の利用者の Assertion を返していた**（SAML Profiles §4.1.4.1 は、エラーの応答を求める）。
            string subjectRefusal = "";
            SAML2Enum.NameIDFormat? subjectFormat = null;
            string subjectNameId = null;
            bool hasSubject = CmnEndpoints.ReadRequestSubject(samlRequest, out subjectFormat, out subjectNameId, out subjectRefusal);

            //   **`NameIDPolicy` が無ければ、名指しの形式で応える**（3.4.1.4 は、形式を変えてよいのを `NameIDPolicy` で指定したときだけとする）。
            if (!nameIDFormat.HasValue && subjectFormat.HasValue) nameIDFormat = subjectFormat;
            if (!nameIDFormat.HasValue) nameIDFormat = SAML2Enum.NameIDFormat.Unspecified;

            //  **応答は、HTTP-POST だけで返す**（#445）。
            //    **SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect Binding を使うことを禁じる**（MUST NOT。
            //    応答は多くのブラウザの URL の長さの上限を超えやすい）。**§4.1.3.5 も、HTTP-POST と HTTP-Artifact だけを挙げる**（Artifact は持たない）。
            //    **要求の `ProtocolBinding` が HTTP-Redirect でも、POST で返す**（断らない。Open棟梁 の部品に `UnsupportedBinding` が無く、
            //    断ると Redirect を求める SP が SSO できなくなるため。#445 で決めた）。
            //    **以前は要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた。**
            SAML2Enum.ProtocolBinding? protocolBinding = SAML2Enum.ProtocolBinding.HttpPost;

            // nameIDFormat.Valueに合わせて処理（PPID）
            //  **sub の算出も属性も、エラー応答では要らない値**（Assertion を組み込まない。#278）。
            string sub = "";
            List<Tuple<string, string, string, string>> attributes = null;

            if (statusCode == SAML2Enum.StatusCode.Success)
            {
                //  **利用者も受け取る**（#286 の段階 4）。**属性に入れる値を、引き直さずに使う。**
                ApplicationUser user = null;
                sub = PPIDExtension.GetSubForSAML2(
                    iss, identity.Name, nameIDFormat.Value, out user);

                // **メアドと利用者名を属性で返す**（#286 の段階 4）。
                if (user != null)
                {
                    attributes = CmnEndpoints.AttributesOf(user.Email, user.UserName, user.EmailConfirmed);
                }

                // **NameID に `<`・`&`・`{`・XML で使えない文字を含む値は入れない**（#390）。
                //   **以前は、Open棟梁 の部品が NameID を文字列の置換で要素の中に埋め込んでいた**ので、
                //   これらの文字はアサーションの構造や値を変えるか、XML を壊した。
                //   **部品は DOM の API で入れるようになった**（OpenTouryo#700。#412）が、**多重の防御として残す**
                //   （SP が NameID を文字列で扱っても、構造を変える値を受け取らない。XML で使えない文字は、文字参照でも表せない）。
                //   **EmailAddress の形式では、利用者のメアドがそのまま入る**（net10.0 版の検証は `<` を通す）。
                //   **エスケープはしない**（部品が DOM の API で入れるので、二重になる）。
                //   **アサーションを作らず、Responder のエラー応答にする**（SAML Core 3.2.2.2）。
                if (CmnEndpoints.HasXmlMarkup(sub))
                {
                    Logging.MyOperationTrace(string.Format(
                        "SAML2 response was not issued: the NameID ({0}) contains characters that cannot be embedded (client_id: {1}).",
                        nameIDFormat.Value, LogSanitizer.Sanitize(iss)));

                    statusCode = SAML2Enum.StatusCode.Responder;
                    secondLevel = null;
                    sub = "";
                    attributes = null;
                }
                else if (hasSubject)
                {
                    // **要求の `Subject` と、今の利用者を照らす**（#537）。
                    //   **今の利用者から、名指しの形式の NameID を作って、値で比べる**（受けた値から利用者を引く向きにはしない。#537 で決めた）。
                    //   **形式が同じなら、応答に入れる NameID そのもの**と比べる（3.3.4 の「同一」）。
                    //   **違えば（`NameIDPolicy` で別の形式を求めた）、同じ利用者を指すか**を比べる（3.4.1.4 の「MUST refer to the same principal」）。
                    //   **照らせない名指し（`BaseID`・`EncryptedID`・修飾子・知らない形式など）は、一致と見なさない。**
                    bool matched = false;

                    if (string.IsNullOrEmpty(subjectRefusal))
                    {
                        if (!subjectFormat.HasValue || subjectNameId == null)
                        {
                            // **識別子の無い `Subject`**（`SubjectConfirmation` だけ）。**照らす利用者が無い。**
                            matched = true;
                        }
                        else
                        {
                            string expected = (subjectFormat.Value == nameIDFormat.Value)
                                ? sub : PPIDExtension.GetSubForSAML2(iss, identity.Name, subjectFormat.Value);

                            matched = string.Equals(expected, subjectNameId, StringComparison.Ordinal);

                            if (!matched) subjectRefusal = "the NameID does not identify the signed-in user";
                        }
                    }

                    if (!matched)
                    {
                        // **エラーの応答で、Assertion を入れない**（SAML Profiles §4.1.4.1）。
                        //   **状態コードは Requester、2 段目は `UnknownPrincipal`**（SAML Core 3.4.1.4 の MAY。`UnknownPrincipal` は 2 段目の値で、最上位に置けない。3.2.2.2）。
                        //   **#537 では、部品が状態コードを 1 段でしか出せず、Requester だけだった**（OpenTouryo#794。#539）。
                        Logging.MyOperationTrace(string.Format(
                            "SAML2 response was not issued: the Subject of the request does not strongly match ({0}. client_id: {1}).",
                            subjectRefusal, LogSanitizer.Sanitize(iss)));

                        statusCode = SAML2Enum.StatusCode.Requester;
                        secondLevel = SAML2Enum.SecondLevelStatusCode.UnknownPrincipal;
                        sub = "";
                        attributes = null;
                    }
                }
            }

            //  **Success には 2 段目を書かない**（部品も受けない。#539）。
            if (statusCode == SAML2Enum.StatusCode.Success) secondLevel = null;

            //  **応答の組み立てと署名は Open棟梁 の `SAML2Client`**（#294）。
            //    **返す先・NameID・属性・Binding の決めは、ここに残る。**
            //    **有効期間は `Config` の値を渡す**（無ければ id_token の期間に倒す。Open棟梁 #634 の補足 3-4）。
            double expiresInSeconds = Config.Saml2AssertionExpireTimeSpanFromMinutes * 60;

            //  **Audience は、SP の entityID（要求の Issuer そのもの）**（SAML Profiles §4.1.4.2。#389）。
            //    **`iss` は "http://" を外した client_id** なので使わない（`ClientIdOf`）。要求の Issuer を読み直す。
            //    **以前は ACS の URL を入れていた**（Open棟梁 の `audience` を受けない版）。**設定で戻す分岐は作らない**（#389 で決めた）。
            //    要求の Issuer は登録と照合済み（登録が無ければ、上で応答しない）。
            string audience = SAML2Bindings.GetIssuerInRequest(samlRequest, samlNsMgr);

            // SamlResponseのエンコと署名（POST Binding。署名は XML の中に入る）
            samlResponse = SAML2Client.CreatePostResponse(
                CmnServerParams.IssuerId, rtnUrl, audience, inResponseTo, statusCode, secondLevel,
                sub, nameIDFormat.Value, authnContextClassRef,
                expiresInSeconds, attributes, dsX509.X509Certificate.GetRSAPrivateKey());

            return protocolBinding;
        }

        #region private

        /// <summary>要求の `Subject` を読む（#537）</summary>
        /// <param name="samlRequest">XmlDocument（読めていなければ null）</param>
        /// <param name="format">out（`NameID` の形式。識別子が無い・照らせないなら null。`Format` が無ければ unspecified）</param>
        /// <param name="nameId">out（`NameID` の値。識別子が無い・照らせないなら null）</param>
        /// <param name="refusal">out（**照らせない**なら、その理由。照らせるなら空）</param>
        /// <returns>`Subject` が在るか</returns>
        /// <remarks>
        /// **この IdP が出す `Subject` は、修飾子の無い `NameID` と、bearer の `SubjectConfirmation` だけ**なので、
        /// **それと強く一致しうる名指しだけを照らす**（SAML Core 3.3.4）。次は照らせない（一致と見なさない）。
        ///
        /// - **`BaseID`・`EncryptedID`、知らない子の要素、2 つ以上の `NameID`**
        /// - **`NameID` の `Format` の外の属性**（`NameQualifier`・`SPNameQualifier`・`SPProvidedID`。値が「同一」にならない）、子の要素
        /// - **出せない形式**（transient・知らない形式）
        /// - **bearer でない、または中身を持つ `SubjectConfirmation`**（同じやり方で確かめられると言えない）
        ///
        /// **`NameID` の値は、テキストのつなぎ**（コメントは落ちる。Exclusive C14N の署名の対象と同じ）。**前後の空白も、そのまま比べる。**
        /// </remarks>
        private static bool ReadRequestSubject(
            XmlDocument samlRequest,
            out SAML2Enum.NameIDFormat? format, out string nameId, out string refusal)
        {
            format = null;
            nameId = null;
            refusal = "";

            XmlElement root = (samlRequest != null) ? samlRequest.DocumentElement : null;
            if (root == null) return false;

            XmlElement subject = null;
            foreach (XmlNode node in root.ChildNodes)
            {
                XmlElement e = node as XmlElement;
                if (e != null && e.LocalName == "Subject" && e.NamespaceURI == SAML2Const.UrnAssertion)
                {
                    if (subject != null)
                    {
                        refusal = "more than one Subject";
                        return true;
                    }
                    subject = e;
                }
            }

            if (subject == null) return false;

            XmlElement nameIdElement = null;

            foreach (XmlNode node in subject.ChildNodes)
            {
                XmlElement e = node as XmlElement;
                if (e == null) continue;

                if (e.NamespaceURI == SAML2Const.UrnAssertion && e.LocalName == "NameID" && nameIdElement == null)
                {
                    nameIdElement = e;
                }
                else if (e.NamespaceURI == SAML2Const.UrnAssertion && e.LocalName == "SubjectConfirmation")
                {
                    bool hasContent = false;
                    foreach (XmlNode c in e.ChildNodes)
                    {
                        if (c is XmlElement) hasContent = true;
                    }

                    if (e.GetAttribute("Method") != SAML2Const.UrnMethodBearer || hasContent)
                    {
                        refusal = "a SubjectConfirmation other than a bare bearer";
                        return true;
                    }
                }
                else
                {
                    // **BaseID・EncryptedID・2 つ目の NameID・知らない要素**
                    refusal = "an identifier other than a single NameID (" + e.LocalName + ")";
                    return true;
                }
            }

            if (nameIdElement == null) return true; // 識別子の無い Subject

            foreach (XmlAttribute a in nameIdElement.Attributes)
            {
                if (a.Name != "Format" && a.Prefix != "xmlns" && a.Name != "xmlns")
                {
                    refusal = "a qualified NameID (" + a.LocalName + ")";
                    return true;
                }
            }

            System.Text.StringBuilder value = new System.Text.StringBuilder();
            foreach (XmlNode c in nameIdElement.ChildNodes)
            {
                if (c is XmlElement)
                {
                    refusal = "a NameID with child elements";
                    return true;
                }

                if (c.NodeType == XmlNodeType.Text || c.NodeType == XmlNodeType.CDATA
                    || c.NodeType == XmlNodeType.Whitespace || c.NodeType == XmlNodeType.SignificantWhitespace)
                {
                    value.Append(c.Value);
                }
            }

            string formatUrn = nameIdElement.HasAttribute("Format")
                ? nameIdElement.GetAttribute("Format") : SAML2Const.UrnNameIDFormatUnspecified;

            SAML2Enum.NameIDFormat? f = null;
            SAML2Enum.StringToEnum(formatUrn, out f);

            if (!f.HasValue || f.Value == SAML2Enum.NameIDFormat.Transient)
            {
                // **出せない形式**（transient は持たない。PPIDExtension）
                refusal = "a NameID format that this IdP does not issue";
                return true;
            }

            format = f;
            nameId = value.ToString();
            return true;
        }

        /// <summary>この IdP の SAML2 の口の URL（要求の `Destination` と比べる。#392）</summary>
        /// <remarks>
        /// **自己テスト・ID 連携の SP が `Destination` に入れる値と同じ**（#391）。
        /// **一字一句で比べる**（事前登録の ACS URL の照合と同じ扱い。#276）。
        /// </remarks>
        private static string Saml2RequestUrl
        {
            get
            {
                return Config.OAuth2AuthorizationServerEndpointsRootURI + Config.Saml2RequestEndpoint;
            }
        }

        /// <summary>要求の Issuer から、client_id を作る</summary>
        /// <param name="iss">要求の Issuer</param>
        /// <returns>client_id</returns>
        /// <remarks>当該IdP/Stsの仕様（client_idを流用するので）</remarks>
        private static string ClientIdOf(string iss)
        {
            return (iss ?? "").Replace("http://", "");
        }

        /// <summary>値が NCName（xs:ID の字句の形）か</summary>
        /// <param name="value">値</param>
        /// <returns>NCName なら true（null・空は false）</returns>
        /// <remarks>
        /// **NCName は、引用符・`&lt;`・`&amp;`・空白・`:` を含まない**（Namespaces in XML 1.0 §3）。
        /// </remarks>
        private static bool IsNCName(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            try
            {
                XmlConvert.VerifyNCName(value);
                return true;
            }
            catch (XmlException)
            {
                return false;
            }
        }

        /// <summary>テンプレートの要素の中身に、文字列の置換で入れられない値か</summary>
        /// <param name="value">値</param>
        /// <returns>入れられなければ true</returns>
        /// <remarks>
        /// - `&lt;`・`&amp;`：XML の構造を変えるか壊す
        /// - `{`：部品は置換を順に行うので、後の置換の印（`{Recipient}` など）が書き換わる
        /// - XML で使えない文字（制御文字など）：XML を壊す
        /// </remarks>
        private static bool HasXmlMarkup(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            if (value.IndexOfAny(new char[] { '<', '&', '{' }) >= 0)
            {
                return true;
            }

            try
            {
                XmlConvert.VerifyXmlChars(value);
                return false;
            }
            catch (XmlException)
            {
                return true;
            }
        }

        /// <summary>client_id に登録された、署名を検証する鍵（RSA）</summary>
        /// <param name="clientId">client_id</param>
        /// <returns>RSA（登録が無ければ null）</returns>
        private static RSA RsaOf(string clientId)
        {
            // rsa from iss
            string pubKey = Helper.GetInstance().GetJwkRsaPublickey(clientId);

            if (string.IsNullOrEmpty(pubKey))
            {
                return null;
            }

            pubKey = CustomEncode.ByteToString(
                CustomEncode.FromBase64UrlString(pubKey), CustomEncode.us_ascii);

            // 鍵変換
            return new RsaPublicKeyConverter(JWS_RSA.RS._256).JwkToProvider(pubKey);
        }

        /// <summary>アサーションに入れる属性（メアド・email_verified・利用者名）</summary>
        /// <param name="email">メアド</param>
        /// <param name="userName">利用者名</param>
        /// <param name="emailVerified">メアドを確かめたか</param>
        /// <returns>属性の並び（Name, FriendlyName, NameFormat, 値）</returns>
        /// <remarks>
        /// **名前は Open棟梁 の `SAML2Const` が持つ**（読む側の `SAML2Attributes` と同じもの）。
        /// **`email_verified` は、メアドを出すときだけ添える。**
        /// </remarks>
        private static List<Tuple<string, string, string, string>> AttributesOf(
            string email, string userName, bool emailVerified)
        {
            List<Tuple<string, string, string, string>> ret = new List<Tuple<string, string, string, string>>();

            if (!string.IsNullOrEmpty(email))
            {
                ret.Add(Tuple.Create(SAML2Const.UrnOidMail,
                    SAML2Const.FriendlyNameMail, SAML2Const.UrnAttrNameFormatUri, email));
                ret.Add(Tuple.Create(OAuth2AndOIDCConst.email_verified,
                    "", SAML2Const.UrnAttrNameFormatBasic, emailVerified ? "true" : "false"));
            }

            if (!string.IsNullOrEmpty(userName))
            {
                ret.Add(Tuple.Create(SAML2Const.UrnOidUid,
                    SAML2Const.FriendlyNameUid, SAML2Const.UrnAttrNameFormatUri, userName));
            }

            return ret;
        }

        #endregion

        // VerifySamlResponseはクライアントライブラリなので、
        // Touryo.Infrastructure.Framework.Authenticationに実装
    }
}
