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
//* クラス名        ：IdFederationAuthTime
//* クラス日本語名  ：ID 連携で、上流の認証時刻を読み、サインインの auth_time を決める
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/15  玄人 幸道         新規（#563。OIDC Core 1.0 §2・OWASP ASVS 5.0.0 6.8.4）
//**********************************************************************************

using System;
using System.Globalization;
using System.Xml;

using Newtonsoft.Json.Linq;

using MultiPurposeAuthSite.TokenProviders;

// OpenTouryo
using Touryo.Infrastructure.Framework.Authentication;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// ID 連携で、上流の認証時刻を読み、サインインの `auth_time` を決める（#563）。
    /// </summary>
    /// <remarks>
    /// **以前は、上流から戻った時刻を `auth_time` にしていた**（`InitSessionAfterlogin`）。
    /// **上流で何時間も前に認証した利用者でも、RP には「今認証した」と伝わり、RP の `max_age` を満たしたことになった。**
    /// **再認証を求められても上流へ伝えなかった**ので、上流にセッションが残っていれば、認証し直さずに入れた。
    ///
    /// 決めたこと（人の判断）：
    ///
    /// | 上流の認証時刻 | 再認証を求めていない | 再認証を求めている（印がある） |
    /// |---|---|---|
    /// | 在る | **上流の時刻**（今より後なら今） | 印の時刻（から時計のずれを引いた時刻）より後なら**上流の時刻**、前なら**断る** |
    /// | 無い | **今の時刻**（従来どおり） | **断る**（上流が認証し直したかを確かめられない） |
    ///
    /// **古い上流の時刻は、そのまま `max_age` の判定に掛かる**（`CmnEndpoints.CheckAuthTime`）。
    /// **超えていれば、認可エンドポイントが再認証の印を残してサインインし直させ、2 回目は上流へ再認証を求める**
    /// （OIDC は `prompt=login`・`max_age=0`、SAML2 は `ForceAuthn="true"`）。
    /// </remarks>
    public static class IdFederationAuthTime
    {
        /// <summary>上流と、この OP の時計のずれの許容幅（秒）</summary>
        /// <remarks>
        /// **再認証を求めた時刻と比べるときだけ使う**（求めた時刻より少し前の上流の時刻を、ずれとして受ける）。
        /// </remarks>
        public const int ClockSkewSeconds = 60;

        /// <summary>再認証の印の時刻を、新しいときだけ返す（#563）</summary>
        /// <param name="askedAt">印の時刻（再認証を求めた時刻。UTC。無ければ null）</param>
        /// <param name="nowUtc">今の時刻（UTC）</param>
        /// <returns>求めてから `CmnEndpoints.ReAuthenticationMarkerLifetimeSeconds` 以内なら askedAt、古ければ null</returns>
        /// <remarks>
        /// **印の Cookie はブラウザを閉じるまで残る**（期限を持たない）。**認可エンドポイントが印を有効とみなす長さと同じにする**
        /// （古い印で、関係の無い ID 連携に、上流の再認証を求めたり、断ったりしない。#563 の別モデルのレビュー）。
        /// </remarks>
        public static DateTime? FreshReAuthAskedAt(DateTime? askedAt, DateTime nowUtc)
        {
            if (!askedAt.HasValue
                || CmnEndpoints.ReAuthenticationMarkerLifetimeSeconds < (nowUtc - askedAt.Value).TotalSeconds)
            {
                return null;
            }

            return askedAt;
        }

        /// <summary>上流の ID トークンに `auth_time` を求める `claims` パラメタの値（OIDC Core 1.0 §5.5）</summary>
        public const string ClaimsRequest = "{\"id_token\":{\"auth_time\":{\"essential\":true}}}";

        /// <summary>決めた結果</summary>
        public enum Decision
        {
            /// <summary>上流の認証時刻を使う</summary>
            UseUpstream,

            /// <summary>今の時刻を使う（上流が時刻を返さず、再認証も求めていない）</summary>
            UseNow,

            /// <summary>断る（再認証を求めたのに、上流が時刻を返さない）</summary>
            RefuseNoAuthTime,

            /// <summary>断る（再認証を求めたのに、上流の認証が求めた時刻より前）</summary>
            RefuseStale
        }

        /// <summary>上流の ID トークンの `auth_time` を読む（OIDC Core 1.0 §2）</summary>
        /// <param name="idTokenPayload">署名を確かめた ID トークンの payload</param>
        /// <returns>認証時刻（UTC。無い・読めなければ null）</returns>
        /// <remarks>
        /// **`auth_time` は JSON の数値**（秒）。**文字列の数字も受ける**（`CmnJwtToken.TryReadNumericDate`。Open棟梁 の読み方にそろえる）。
        /// </remarks>
        public static DateTime? FromIdToken(JObject idTokenPayload)
        {
            if (idTokenPayload == null)
            {
                return null;
            }

            JToken value = idTokenPayload[OAuth2AndOIDCConst.auth_time];

            if (value == null || value.Type == JTokenType.Null)
            {
                return null;
            }

            if (!CmnJwtToken.TryReadNumericDate(value, true, out decimal seconds)
                || seconds < 0 || 253402300799m < seconds)
            {
                return null;
            }

            return DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(seconds)).UtcDateTime;
        }

        /// <summary>上流の SAML2 の応答の `AuthnInstant` を読む（SAML Core 2.7.2）</summary>
        /// <param name="verifiedResponse">検証に通った応答（`SAML2VerifyResult.Response`）</param>
        /// <returns>認証時刻（UTC。無い・読めない・ちょうど 1 つでなければ null）</returns>
        /// <remarks>
        /// **署名を確かめた Assertion（`Response` の直下の、ちょうど 1 つの `Assertion`）から読む**
        /// （Open棟梁 の `VerifyResponseWithReason` が値を読む場所と同じ。署名の付け替えで別の値を読まない）。
        /// **`AuthnStatement` がちょうど 1 つでなければ読まない**（どれが認証の時刻か決められない）。
        /// </remarks>
        public static DateTime? FromSaml2Response(XmlDocument verifiedResponse)
        {
            if (verifiedResponse == null)
            {
                return null;
            }

            XmlNamespaceManager ns = SAML2Bindings.CreateNamespaceManager(verifiedResponse);

            XmlNodeList assertions = verifiedResponse.SelectNodes(SAML2Const.XPathAssertionInResponse, ns);

            if (assertions == null || assertions.Count != 1)
            {
                return null;
            }

            XmlNodeList statements = assertions[0].SelectNodes("saml:AuthnStatement", ns);

            if (statements == null || statements.Count != 1)
            {
                return null;
            }

            string instant = ((XmlElement)statements[0]).GetAttribute("AuthnInstant");

            return IdFederationAuthTime.ParseXsDateTime(instant);
        }

        /// <summary>サインインの `auth_time` を決める</summary>
        /// <param name="upstreamAuthTime">上流の認証時刻（UTC。無ければ null）</param>
        /// <param name="reAuthAskedAt">再認証を求めた時刻（UTC。求めていなければ null）</param>
        /// <param name="nowUtc">今の時刻（UTC）</param>
        /// <param name="authTime">out サインインの auth_time（断るときは今の時刻）</param>
        /// <returns>決めた結果</returns>
        public static Decision Decide(
            DateTime? upstreamAuthTime, DateTime? reAuthAskedAt, DateTime nowUtc, out DateTime authTime)
        {
            authTime = nowUtc;

            if (!upstreamAuthTime.HasValue)
            {
                return reAuthAskedAt.HasValue ? Decision.RefuseNoAuthTime : Decision.UseNow;
            }

            if (reAuthAskedAt.HasValue
                && upstreamAuthTime.Value < reAuthAskedAt.Value.AddSeconds(-IdFederationAuthTime.ClockSkewSeconds))
            {
                return Decision.RefuseStale;
            }

            //  **今より後の時刻は、今にする**（上流の時計が進んでいても、未来の auth_time を RP へ出さない）。
            authTime = (nowUtc < upstreamAuthTime.Value) ? nowUtc : upstreamAuthTime.Value;
            return Decision.UseUpstream;
        }

        /// <summary>xs:dateTime を UTC で読む</summary>
        /// <param name="value">値</param>
        /// <returns>UTC の時刻（読めなければ null）</returns>
        /// <remarks>**時差の無い値は UTC として読む**（SAML Core 1.3.3 は UTC で書くことを求める）。</remarks>
        public static DateTime? ParseXsDateTime(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            if (DateTime.TryParse(value.Trim(), CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out DateTime parsed))
            {
                return DateTime.SpecifyKind(parsed, DateTimeKind.Utc);
            }

            return null;
        }
    }
}
