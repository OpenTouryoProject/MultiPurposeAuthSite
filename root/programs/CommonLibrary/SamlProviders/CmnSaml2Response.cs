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
//* クラス名        ：CmnSaml2Response
//* クラス日本語名  ：SAML2 の応答（SAMLResponse）の検証結果を、この製品の表示にする
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/10  玄人 幸道         新規（#286 の段階 1：鍵と期待Issuerを引数で受ける）
//*  2026/10/12  玄人 幸道         SigAlgの固定をやめ、RSAを受ける版に移した（Open棟梁 #604）
//*  2026/10/13  玄人 幸道         検証鍵にRSAを受けるオーバーロードを足した（#291）
//*  2026/10/14  玄人 幸道         鍵の列を受ける版を足した（#292 の段階 3）
//*  2026/11/17  玄人 幸道         ReasonOf に SP の entityID を受け、Audience の不一致の理由に出す（#389）
//*  2026/11/17  玄人 幸道         Redirect Binding の送り先の URL にクエリ文字列を足す AppendQuery を足した（クエリを持つ送り先では & でつなぐ。#393）
//*  2026/12/03  玄人 幸道         ReasonOf に NotYetValid（NotBefore が未来・読めない。OpenTouryo#733）の理由を足した（#453）
//*  2026/12/13  玄人 幸道         ReasonOf に DestinationMismatch（署名した応答の Destination が ACS URL と違う・無い。OpenTouryo#792）の理由を足した（#539）
//*  2026/12/13  玄人 幸道         ReasonOf のエラー応答の理由に、2 段目の状態コードを添える（SAML Core 3.2.2.2。OpenTouryo#794。#539）
//*  2026/12/16  玄人 幸道         ReasonOf に NotBearer・ConditionIndeterminate（OpenTouryo#798）の理由を足した（#573）
//*  2026/12/30  玄人 幸道         ID 連携の ACS が断ったときの操作ログの行を組み立てる IdFederationNotAcceptedTrace を足した（地域化しない理由の名前と要求の ID。#631）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Log;

/// <summary>MultiPurposeAuthSite.SamlProviders</summary>
namespace MultiPurposeAuthSite.SamlProviders
{
    /// <summary>
    /// SAML2 の応答（SAMLResponse）を検証した結果を、この製品の表示にする（#286 の段階 1）。
    /// </summary>
    /// <remarks>
    /// **検証の本体は Open棟梁 の `SAML2Client.VerifyResponseWithReason`**（#294）。
    /// **鍵と期待値（Issuer / ACS URL / InResponseTo / RelayState）は、呼び出し側が渡す**
    /// （自己テストは自分、ID 連携は上流）。
    ///
    /// **ここに残るのは、この製品の決め**である。
    ///
    /// | | |
    /// |---|---|
    /// | **理由の文言** | **日本語で、照合した値を添える**（**画面と OPERATION ログ（#253）が使う。`SA-*` が画面の文言を測っている**。#278） |
    /// | **証明書の読み込み** | **設定の `.cer` から検証鍵を作る**（`RsaFromCerFile`） |
    /// | **XML の表示** | **字下げして出す**（目視のため。#246 の項目 3） |
    /// </remarks>
    public class CmnSaml2Response
    {
        #region Redirect Binding の URL

        /// <summary>Redirect Binding の送り先の URL に、符号化した要求・応答のクエリ文字列を足す（#393）</summary>
        /// <param name="url">送り先の URL（上流の SSO の口、SP の登録済みの ACS URL。クエリを持っていてもよい）</param>
        /// <param name="query">足すクエリ文字列（`SAMLRequest`・`SAMLResponse` など。先頭に `?`・`&amp;` を付けない）</param>
        /// <returns>URL</returns>
        /// <remarks>
        /// **SAML Bindings §3.4.4.1 の 4 は、符号化した値を「URL のクエリ文字列のパラメタとして足す」**（置き換えない）。
        /// **送り先がクエリを持っていれば `&amp;` で、持っていなければ `?` でつなぐ。**
        /// **以前は常に `?` でつないでいた**ので、クエリを持つ送り先では `?` が 2 つになり、相手が `SAMLRequest`・`SAMLResponse` を読めなかった（#393）。
        ///
        /// - 送り先が `?`・`&amp;` で終わっていれば、そのまま続ける（区切りを重ねない）
        /// - 足すものが空なら、送り先をそのまま返す
        /// - **フラグメント（`#`）は扱わない**（SAML の口の URL はフラグメントを持たない。持っていれば、その後ろに付く）
        /// </remarks>
        public static string AppendQuery(string url, string query)
        {
            url = url ?? "";

            if (string.IsNullOrEmpty(query))
            {
                return url;
            }

            if (url.IndexOf('?') < 0)
            {
                return url + "?" + query;
            }

            if (url.EndsWith("?") || url.EndsWith("&"))
            {
                return url + query;
            }

            return url + "&" + query;
        }

        #endregion

        #region 判定

        /// <summary>判定（画面に出す）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <returns>NORMAL_END / ABNORMAL_END</returns>
        /// <remarks>**認証の判断には `IsValid` だけを使う**（Open棟梁 の決め）。</remarks>
        public static string VerdictOf(SAML2VerifyResult result)
        {
            return (result != null && result.IsValid) ? Const.VerdictNormalEnd : Const.VerdictAbnormalEnd;
        }

        /// <summary>ID 連携の ACS が応答を断ったときの、操作ログの行（#631）</summary>
        /// <param name="detail">理由の説明（`ReasonOf` の文言など。地域化される）</param>
        /// <param name="code">理由の名前（`SAML2VerifyResult.Reasons` の名前など。地域化しない）</param>
        /// <param name="requestId">開始で控えた AuthnRequest の ID（応答の `InResponseTo` と照合する値）</param>
        /// <returns>操作ログの行</returns>
        /// <remarks>
        /// **E2E が、断った理由をこの行から読む**（ACS は利用者に共通のエラー画面だけを返すので、画面からは読めない。#631）。
        /// - **理由の名前は地域化しない**（`detail` はサーバの言語で日本語にも英語にもなる）
        /// - **要求の ID で、どの要求の行かを引く**（通しでは、同時に走るテストの行が同じファイルに混ざる）。
        ///   **ID はサイトが作った推測できない値で、使い切り**（`IdFederationSaml2Replay`）なので、ログに出してよい。
        ///   **応答から読んだ値ではなく、開始で控えた値**なので、読めない応答でも出せる。改行などは `LogSanitizer` で除く
        /// - **書式を変えるなら、E2E の `SiteLog` も直す**
        /// </remarks>
        public static string IdFederationNotAcceptedTrace(string detail, string code, string requestId)
        {
            return string.Format(
                "The SAML2 ID federation was not accepted. ({0}) [code: {1}, request: {2}]",
                detail, code, LogSanitizer.Sanitize(requestId ?? ""));
        }

        /// <summary>判定の理由（画面とログに出す）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <param name="expectedIssuer">期待した Issuer</param>
        /// <param name="expectedSpEntityId">自分（SP）の entityID（Audience と照合する。#389）</param>
        /// <param name="expectedAcsUrl">自分の ACS URL（Recipient と、署名した応答の Destination と照合する）</param>
        /// <param name="expectedInResponseTo">送った AuthnRequest の ID</param>
        /// <returns>理由（日本語）</returns>
        /// <remarks>
        /// **Open棟梁 の `ReasonDescription` は英文で、値を入れない。**
        /// **この製品は、従来どおり日本語で、照合した値を添える**（Open棟梁 #634 の補足 3-2）。
        /// **ID は秘密ではないが、照合の証拠になる**ので出す。
        /// </remarks>
        public static string ReasonOf(SAML2VerifyResult result,
            string expectedIssuer, string expectedSpEntityId, string expectedAcsUrl, string expectedInResponseTo)
        {
            switch (result.Reason)
            {
                case SAML2VerifyResult.Reasons.Valid:
                    return Resources.Diagnostics.Saml2Valid;

                case SAML2VerifyResult.Reasons.NoResponse:
                    return Resources.Diagnostics.Saml2NoResponse;

                case SAML2VerifyResult.Reasons.NoSigAlg:
                    return Resources.Diagnostics.Saml2NoSigAlg;

                case SAML2VerifyResult.Reasons.NoKey:
                    // **鍵が無ければ検証できない。** **通してはならない。**
                    return Resources.Diagnostics.Saml2NoKey;

                case SAML2VerifyResult.Reasons.Unreadable:
                    return Resources.Diagnostics.Saml2Unreadable;

                case SAML2VerifyResult.Reasons.ErrorStatus:
                    //  **2 段目の状態コードが在れば添える**（SAML Core 3.2.2.2。OpenTouryo#794 から部品が読む。#539）。
                    return string.Format(Resources.Diagnostics.Saml2ErrorStatus,
                        result.StatusCode + CmnSaml2Response.SecondLevelOf(result));

                case SAML2VerifyResult.Reasons.Expired:
                    if (result.NotExpired == false)
                    {
                        return string.Format(Resources.Diagnostics.Saml2Expired,
                            CmnSaml2Response.NotOnOrAfterOf(result));
                    }

                    // **NotOnOrAfter が無い・読めない**（従来どおり、署名の検証で落ちたものとして扱う）。
                    return Resources.Diagnostics.Saml2SignatureInvalid;

                case SAML2VerifyResult.Reasons.NotYetValid:
                    //  **NotBefore が、時計のずれの許容幅を超えて未来か、読めない**（SAML Core 2.5.1.2。OpenTouryo#733。#453）。
                    //  **以前は `default` に落ち、「署名が不正」と出していた**（断ることは同じ）。
                    return string.Format(Resources.Diagnostics.Saml2NotYetValid,
                        CmnSaml2Response.OrNone(CmnSaml2Response.NotBeforeOf(result)));

                case SAML2VerifyResult.Reasons.IssuerMismatch:
                    return string.Format(Resources.Diagnostics.Saml2IssuerMismatch,
                        CmnSaml2Response.OrNone(result.Issuer), expectedIssuer);

                case SAML2VerifyResult.Reasons.AudienceMismatch:
                    //  **Audience は SP の entityID と照合する**（SAML Profiles §4.1.4.2。#389。以前は ACS の URL）。
                    return string.Format(Resources.Diagnostics.Saml2AudienceMismatch,
                        CmnSaml2Response.OrNone(result.Audience), expectedSpEntityId);

                case SAML2VerifyResult.Reasons.RecipientMismatch:
                    return string.Format(Resources.Diagnostics.Saml2RecipientMismatch,
                        CmnSaml2Response.OrNone(result.Recipient), expectedAcsUrl);

                case SAML2VerifyResult.Reasons.DestinationMismatch:
                    //  **署名した応答（Response を署名した POST・Redirect）の Destination は、受けた ACS の URL**（SAML Bindings §3.4.5.2・§3.5.5.2 の MUST）。
                    //  **OpenTouryo#792 から部品が照合する。** **以前は `default` に落ち、「署名が不正」と出していた**（#539）。
                    return string.Format(Resources.Diagnostics.Saml2DestinationMismatch,
                        CmnSaml2Response.OrNone(result.Destination), expectedAcsUrl);

                case SAML2VerifyResult.Reasons.NotBearer:
                    //  **照合する SubjectConfirmation（SubjectConfirmationData を持つもの）の Method が bearer でない**（SAML Profiles §4.1.4.2・§4.1.4.3）。
                    //  **OpenTouryo#798 から部品が断る。** case が無いと `default` に落ち、「署名が不正」と出る（#573）。
                    return Resources.Diagnostics.Saml2NotBearer;

                case SAML2VerifyResult.Reasons.ConditionIndeterminate:
                    //  **Conditions に評価できない条件が在る**（Indeterminate の Assertion は拒否する。SAML Core 2.5.1.1）。
                    //  **OpenTouryo#798 から部品が断る。** case が無いと `default` に落ち、「署名が不正」と出る（#573）。
                    return Resources.Diagnostics.Saml2ConditionIndeterminate;

                case SAML2VerifyResult.Reasons.InResponseToMismatch:
                    return string.Format(Resources.Diagnostics.Saml2InResponseToMismatch,
                        CmnSaml2Response.OrNone(result.InResponseTo), expectedInResponseTo);

                case SAML2VerifyResult.Reasons.RelayStateMismatch:
                    return Resources.Diagnostics.Saml2RelayStateMismatch;

                default:
                    // SignatureInvalid / Conflicted（Response と Assertion の食い違い）
                    return Resources.Diagnostics.Saml2SignatureInvalid;
            }
        }

        #endregion

        #region 表示

        /// <summary>バインディング（どう受け取ったか）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <returns>表示する文字列</returns>
        public static string BindingOf(SAML2VerifyResult result)
        {
            return result.IsRedirect
                ? Resources.Diagnostics.Saml2BindingRedirect : Resources.Diagnostics.Saml2BindingPost;
        }

        /// <summary>NotOnOrAfter（表示する形。無ければ空）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <returns>yyyy-MM-dd HH:mm:ss</returns>
        public static string NotOnOrAfterOf(SAML2VerifyResult result)
        {
            return (result.NotOnOrAfter == null)
                ? "" : ((DateTime)result.NotOnOrAfter).ToString("yyyy-MM-dd HH:mm:ss");
        }

        /// <summary>NotBefore（表示する形。無い・読めなければ空。#453）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <returns>yyyy-MM-dd HH:mm:ss（UTC）</returns>
        public static string NotBeforeOf(SAML2VerifyResult result)
        {
            return (result.NotBefore == null)
                ? "" : ((DateTime)result.NotBefore).ToString("yyyy-MM-dd HH:mm:ss");
        }

        /// <summary>XML を字下げして文字列にする（目視のため）</summary>
        /// <param name="xml">XmlDocument（null 可）</param>
        /// <returns>字下げした XML（読めなければ元のまま、それも無ければ空）</returns>
        public static string FormatXml(XmlDocument xml)
        {
            if (xml == null)
            {
                return "";
            }

            try
            {
                StringBuilder sb = new StringBuilder();

                XmlWriterSettings settings = new XmlWriterSettings()
                {
                    Indent = true,
                    IndentChars = "  ",
                    OmitXmlDeclaration = true
                };

                using (XmlWriter writer = XmlWriter.Create(sb, settings))
                {
                    xml.WriteTo(writer);
                }

                return sb.ToString();
            }
            catch (Exception)
            {
                return (xml.DocumentElement == null) ? "" : xml.OuterXml;
            }
        }

        #endregion

        #region 検証鍵

        /// <summary>`.cer` のファイルから、検証鍵（RSA）を作る</summary>
        /// <param name="cerFilePath">`.cer` のパス（空なら null を返す）</param>
        /// <returns>RSA（読めなければ null）</returns>
        /// <remarks>
        /// **証明書の読み込みはターゲットで分ける**（`Extensions/Sts/Helper.cs` と同じ流儀）。
        /// **`new X509Certificate2(path)` は net10.0 で旧形式**（SYSLIB0057）であり、
        /// **`X509CertificateLoader` は net48 に無い。**
        ///
        /// **破棄しない。** **`GetRSAPublicKey()` の鍵は証明書に紐づく**ので、
        /// **先に破棄すると、この後の検証で使えない。**
        ///
        /// **読む場所を 1 か所に寄せてある**（#291）。
        /// **設定の `.cer` を読むのは、ここと、ID 連携の口（メタデータが引けなかったとき）である。**
        /// </remarks>
        public static RSA RsaFromCerFile(string cerFilePath)
        {
            if (string.IsNullOrEmpty(cerFilePath))
            {
                return null;
            }

            try
            {
#if NETFX
                X509Certificate2 x509 = new X509Certificate2(cerFilePath);
#else
                X509Certificate2 x509 = X509CertificateLoader.LoadCertificateFromFile(cerFilePath);
#endif
                return x509.GetRSAPublicKey();
            }
            catch (Exception)
            {
                // **読めない証明書は、鍵が無いものとして扱う。**
                return null;
            }
        }

        #endregion

        #region private

        /// <summary>2 段目の状態コード（在れば「 / 値」。無ければ空）（#539）</summary>
        /// <param name="result">`SAML2Client.VerifyResponseWithReason` の結果</param>
        /// <returns>表示する文字列</returns>
        private static string SecondLevelOf(SAML2VerifyResult result)
        {
            //  **知っている値は名前で、知らない値は受けたまま（長さと文字を絞って）出す**（相手が書いた値。`SecondLevelStatusCodeValue` の remarks）。
            if (result.SecondLevelStatusCode.HasValue)
            {
                return " / " + result.SecondLevelStatusCode.Value;
            }

            if (!string.IsNullOrEmpty(result.SecondLevelStatusCodeValue))
            {
                return " / " + LogSanitizer.Sanitize(result.SecondLevelStatusCodeValue, Const.LogDetailMaxLength);
            }

            return "";
        }

        /// <summary>空なら「（無し）」</summary>
        /// <param name="value">値</param>
        /// <returns>表示する文字列</returns>
        private static string OrNone(string value)
        {
            return string.IsNullOrEmpty(value) ? Resources.Diagnostics.ValueNone : value;
        }

        #endregion
    }
}
