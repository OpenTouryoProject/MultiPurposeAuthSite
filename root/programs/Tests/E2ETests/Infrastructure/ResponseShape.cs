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
//* クラス名        ：ResponseShape
//* クラス日本語名  ：すべての JSON の応答に、口ごとの形の規則を当てる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/04  玄人 幸道         新規（不具合の種類「出力の形が仕様と違う」を、個々のテストに頼らずに見つける。#469 の作業 4）
//*  2026/12/04  玄人 幸道         token_type の値・error_uri の文字と、リダイレクトの応答（307・token_type・error の文字）の規則を足した（#469 の作業 5）
//*  2026/12/05  玄人 幸道         照会の exp・iat・nbf を直したので、Known から #473 を外した（#473）
//*  2026/12/06  玄人 幸道         error_description の地域化を直したので、Known から #474 を外した（#474）
//*  2026/12/08  玄人 幸道         構成ファイルが無い対象（Linux の net48 版）は、対象の判定で飛ばす（#494）
//*  2026/12/13  玄人 幸道         IdP が出す SAML2 の応答（HTTP-POST の自動送信フォーム）にも、形の規則（Saml2ResponseShape）を当てる（#484）
//*  2026/12/13  玄人 幸道         PAR の expires_in が正の整数であることを見る（SH-PAR-3。RFC 9126 §2.2。#487）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// E2E のすべての JSON の応答に、**口（エンドポイント）ごとの形の規則**を当てる（#469 の作業 4）。
    ///
    /// ＜なぜ要るか＞
    ///   「出力の形が仕様と違う」不具合（数値が文字列・値の無いクレームが空文字列など）は、
    ///   **その項目を確かめるテストが無ければ見つからない**（ANALYSIS-IdP.testcase.md 2 節）。
    ///   応答はすべて IdPClient.ToJsonResponseAsync を通るので、そこで口ごとの規則を当てれば、
    ///   **どのテストの、どの応答でも**、形の誤りに気付ける。
    ///
    /// ＜どう報告するか＞
    ///   規則から外れたら、いま報告を書いているテスト（TargetTestBase.Report が控える）の
    ///   **検証として落とす**（規則の ID・根拠・実測を書く）。**外れなければ、何も書かない**
    ///   （応答ごとに検証の行を足すと、報告とテストケースの原本が応答の数で揺れるため）。
    ///   起票済みの不適合は Known で外し、「補足」に書くだけにする（Issue 番号を付ける。**直ったら消す**）。
    ///   報告を作る前の要求（Report より先に呼ぶ準備）には当てない。
    ///
    /// ＜当てる範囲＞
    ///   テスト対象（TestEnv.Targets）の URL への要求だけ。ID 連携の上流など、ほかの相手には当てない。
    /// </summary>
    public static class ResponseShape
    {
        /// <summary>いま報告を書いているテスト（TargetTestBase.Report が控える）</summary>
        private static readonly AsyncLocal<TestReport> _current = new AsyncLocal<TestReport>();

        /// <summary>
        /// 起票済みの不適合（規則の ID と口 → Issue 番号）。**直ったら消す。**
        /// </summary>
        private static readonly Dictionary<string, string> Known = new Dictionary<string, string>
        {
        };

        /// <summary>RFC 6749 §5.2 の error・error_description に使える文字（%x20-21 / %x23-5B / %x5D-7E）</summary>
        /// <param name="c">文字</param>
        /// <returns>使えるか</returns>
        private static bool IsErrorChar(char c)
        {
            return (c >= 0x20 && c <= 0x21) || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E);
        }

        /// <summary>いま報告を書いているテストを控える（TargetTestBase.Report から呼ぶ）</summary>
        /// <param name="report">TestReport</param>
        public static void SetCurrent(TestReport report)
        {
            _current.Value = report;
        }

        /// <summary>
        /// 応答に、口ごとの形の規則を当て、外れたものを報告する。
        /// </summary>
        /// <param name="requestUri">要求の URL</param>
        /// <param name="res">応答</param>
        public static void Check(Uri requestUri, JsonResponse res)
        {
            if (requestUri == null || res == null)
            {
                return;
            }

            string endpoint = EndpointOf(requestUri);

            if (endpoint == null)
            {
                return;
            }

            Report(endpoint, Inspect(endpoint, res));
        }

        /// <summary>
        /// リダイレクトの応答（認可エンドポイントなど）に規則を当て、外れたものを報告する。
        /// </summary>
        /// <param name="requestUri">要求の URL</param>
        /// <param name="res">応答</param>
        public static void CheckRedirect(Uri requestUri, AuthZResponse res)
        {
            if (requestUri == null || res == null)
            {
                return;
            }

            string path = TargetPath(requestUri);

            if (path == null)
            {
                return;
            }

            Report(path, InspectRedirect(res));
        }

        /// <summary>
        /// IdP が返した HTTP-POST の自動送信フォームの `SAMLResponse` に、SAML2 の形の規則（`Saml2ResponseShape`）を当てる（#484）。
        /// </summary>
        /// <param name="requestUri">要求の URL</param>
        /// <param name="html">応答の本文（HTML）</param>
        /// <remarks>
        /// **テスト対象への要求の応答だけ**に当てる（ID 連携の上流・Keycloak の応答は、テスト対象が出したものではない）。
        /// **テストが書き換えて送る応答は、要求であって応答ではない**ので当たらない（`RT-485.*` など）。
        /// </remarks>
        public static void CheckSaml2Form(Uri requestUri, string html)
        {
            if (requestUri == null || string.IsNullOrEmpty(html) || html.IndexOf("SAMLResponse", StringComparison.Ordinal) < 0)
            {
                return;
            }

            string path = TargetPath(requestUri);

            if (path == null)
            {
                return;
            }

            string value;

            if (!Html.HiddenInputs(html).TryGetValue("SAMLResponse", out value) || string.IsNullOrEmpty(value))
            {
                return;
            }

            string xml;

            try
            {
                xml = Saml2.FromPostValue(value);
            }
            catch (FormatException)
            {
                Report(path, new List<string[]>() { new[] { "SH-SAML-1", "SAML Bindings §3.5.4", "SAMLResponse を base64 から戻せない" } });
                return;
            }

            Report(path, Saml2ResponseShape.Inspect(xml));
        }

        /// <summary>外れた規則を、いまのテストの報告に書く（既知でなければ落とす）</summary>
        /// <param name="endpoint">口</param>
        /// <param name="findings">外れた規則</param>
        private static void Report(string endpoint, List<string[]> findings)
        {
            TestReport report = _current.Value;

            if (report == null || findings.Count == 0)
            {
                return;
            }

            string[] first = null;

            foreach (string[] f in findings)
            {
                string known;
                string key = f[0] + " " + endpoint;

                if (Known.TryGetValue(key, out known))
                {
                    report.Note("形の判定（既知の不適合 " + known + "） : " + key + " / " + f[2]);
                }
                else if (first == null)
                {
                    first = f;
                }
                else
                {
                    report.Note("形の判定 NG : " + key + " / " + f[2] + "（根拠 : " + f[1] + "）");
                }
            }

            if (first != null)
            {
                // 落とす（Verify が Assert.Fail を投げる）。ほかの外れは、上の補足に書いた。
                report.Verify("応答の形（" + first[0] + " " + endpoint + "。根拠 : " + first[1] + "）",
                    false, "規則どおり", first[2]);
            }
        }

        /// <summary>
        /// 規則を当てる（単体で確かめられるよう、報告と分けている）。
        /// </summary>
        /// <param name="endpoint">口（/token など）</param>
        /// <param name="res">応答</param>
        /// <returns>外れた規則（ID・根拠・実測）</returns>
        public static List<string[]> Inspect(string endpoint, JsonResponse res)
        {
            List<string[]> f = new List<string[]>();
            int status = (int)res.StatusCode;

            // revoke は成功の本文が空。状態コードだけを見る。
            if (endpoint == "/revoke" && status < 400 && status != 200)
            {
                f.Add(new[] { "SH-REV-1", "RFC 7009 §2.2", "成功の状態コードが " + status + "（200 を期待）" });
            }

            if (!res.IsJson || res.Json.ValueKind != JsonValueKind.Object)
            {
                return f;
            }

            JsonElement j = res.Json;

            if (!string.Equals(res.ContentType, "application/json", StringComparison.OrdinalIgnoreCase))
            {
                f.Add(new[] { "SH-1", "RFC 6749 §5.1・§5.2 / RFC 9126 §2.2 / RFC 7662 §2.2 / OIDC Discovery 1.0 §4.2 / OIDC Core 1.0 §5.3.2",
                    "JSON の本文の Content-Type が " + (res.ContentType ?? "(なし)") });
            }

            JsonElement error;

            if (j.TryGetProperty("error", out error))
            {
                InspectError(endpoint, status, j, error, f);
                return f;
            }

            switch (endpoint)
            {
                case "/token":
                    InspectToken(res, j, f);
                    break;
                case "/par":
                    Status(f, "SH-PAR-1", "RFC 9126 §2.2", status, 201);
                    StringMember(f, "SH-PAR-2", "RFC 9126 §2.2", j, "request_uri", true);
                    NumberMember(f, "SH-PAR-3", "RFC 9126 §2.2", j, "expires_in", true);

                    //  **expires_in は正の整数**（RFC 9126 §2.2「as a positive integer」。#487）
                    if (j.TryGetProperty("expires_in", out JsonElement parExpiresIn)
                        && parExpiresIn.ValueKind == JsonValueKind.Number
                        && !(parExpiresIn.TryGetInt64(out long parSeconds) && 0 < parSeconds))
                    {
                        f.Add(new[] { "SH-PAR-3", "RFC 9126 §2.2", "expires_in が正の整数でない（" + parExpiresIn.GetRawText() + "）" });
                    }
                    break;
                case "/userinfo":
                    InspectUserInfo(j, f);
                    break;
                case "/introspect":
                    KindMember(f, "SH-INT-1", "RFC 7662 §2.2", j, "active", true, JsonValueKind.True, JsonValueKind.False);
                    foreach (string n in new[] { "exp", "iat", "nbf" })
                    {
                        NumberMember(f, "SH-INT-2", "RFC 7662 §2.2", j, n, false);
                    }
                    break;
                case "/ciba_authz":
                    InspectCiba(j, f);
                    break;
                case "/device_authz":
                    foreach (string n in new[] { "device_code", "user_code", "verification_uri" })
                    {
                        StringMember(f, "SH-DEV-1", "RFC 8628 §3.2", j, n, true);
                    }
                    StringMember(f, "SH-DEV-1", "RFC 8628 §3.2", j, "verification_uri_complete", false);
                    NumberMember(f, "SH-DEV-2", "RFC 8628 §3.2 / #353", j, "expires_in", true);
                    NumberMember(f, "SH-DEV-2", "RFC 8628 §3.2 / #353", j, "interval", false);
                    break;
                case "/.well-known/openid-configuration":
                    InspectDiscovery(status, j, f);
                    break;
            }

            return f;
        }

        #region 口ごとの規則

        /// <summary>エラーの応答</summary>
        private static void InspectError(string endpoint, int status, JsonElement j, JsonElement error, List<string[]> f)
        {
            if (error.ValueKind != JsonValueKind.String)
            {
                f.Add(new[] { "SH-ERR-1", "RFC 6749 §5.2", "error が " + error.ValueKind });
            }
            else if (!error.GetString().All(IsErrorChar) || error.GetString().Length == 0)
            {
                f.Add(new[] { "SH-ERR-1", "RFC 6749 §5.2", "error に使えない文字 : " + error.GetString() });
            }

            JsonElement desc;

            if (j.TryGetProperty("error_description", out desc))
            {
                if (desc.ValueKind != JsonValueKind.String)
                {
                    f.Add(new[] { "SH-ERR-2", "RFC 6749 §5.2", "error_description が " + desc.ValueKind });
                }
                else
                {
                    string bad = new string(desc.GetString().Where(c => !IsErrorChar(c)).Distinct().Take(5).ToArray());

                    if (bad.Length > 0)
                    {
                        f.Add(new[] { "SH-ERR-2", "RFC 6749 §5.2", "error_description に使えない文字 : " + Escape(bad) });
                    }
                }
            }

            JsonElement uri;

            if (j.TryGetProperty("error_uri", out uri)
                && (uri.ValueKind != JsonValueKind.String || !uri.GetString().All(c => c != 0x20 && IsErrorChar(c))))
            {
                f.Add(new[] { "SH-ERR-4", "RFC 6749 §5.2", "error_uri が文字列でないか、使えない文字を含む" });
            }

            int[] allowed;
            string basis;

            switch (endpoint)
            {
                case "/ciba_authz":
                    allowed = new[] { 400, 401, 403 };
                    basis = "CIBA Core 1.0 §13";
                    break;
                case "/userinfo":
                    allowed = new[] { 400, 401, 403 };
                    basis = "RFC 6750 §3.1";
                    break;
                case "/par":
                    allowed = new[] { 400, 401, 405, 413, 429 };
                    basis = "RFC 9126 §2.3";
                    break;
                case "/.well-known/openid-configuration":
                    return;
                default:
                    allowed = new[] { 400, 401 };
                    basis = "RFC 6749 §5.2";
                    break;
            }

            if (!allowed.Contains(status))
            {
                f.Add(new[] { "SH-ERR-3", basis, "エラーの状態コードが " + status + "（" + string.Join("・", allowed) + " を期待）" });
            }
        }

        /// <summary>トークン応答（と、その中の ID トークン）</summary>
        private static void InspectToken(JsonResponse res, JsonElement j, List<string[]> f)
        {
            Status(f, "SH-TOK-1", "RFC 6749 §5.1", (int)res.StatusCode, 200);
            StringMember(f, "SH-TOK-2", "RFC 6749 §5.1", j, "access_token", true);
            StringMember(f, "SH-TOK-2", "RFC 6749 §5.1", j, "token_type", true);

            foreach (string n in new[] { "refresh_token", "id_token", "scope" })
            {
                StringMember(f, "SH-TOK-2", "RFC 6749 §5.1 / OIDC Core 1.0 §3.1.3.3", j, n, false);
            }

            NumberMember(f, "SH-TOK-3", "RFC 6749 §5.1", j, "expires_in", false);
            TokenType(f, "SH-TOK-5", "OIDC Core 1.0 §3.1.3.3 / RFC 9449 §5", j.TryGetProperty("token_type", out JsonElement tt) && tt.ValueKind == JsonValueKind.String ? tt.GetString() : null);

            string cc = res.Header("Cache-Control");

            if (cc == null || cc.IndexOf("no-store", StringComparison.OrdinalIgnoreCase) < 0)
            {
                f.Add(new[] { "SH-TOK-4", "RFC 6749 §5.1", "Cache-Control が " + (cc ?? "(なし)") });
            }

            JsonElement idt;

            if (j.TryGetProperty("id_token", out idt) && idt.ValueKind == JsonValueKind.String)
            {
                InspectIdToken(idt.GetString(), f);
            }
        }

        /// <summary>ID トークンのクレームの型（JWS だけ。JWE は中を見ない）</summary>
        private static void InspectIdToken(string jwt, List<string[]> f)
        {
            string[] parts = jwt.Split('.');

            if (parts.Length != 3)
            {
                return;
            }

            JsonElement p;

            try
            {
                using (JsonDocument doc = JsonDocument.Parse(Base64Url.Decode(parts[1])))
                {
                    p = doc.RootElement.Clone();
                }
            }
            catch (Exception ex)
            {
                f.Add(new[] { "SH-IDT-1", "OIDC Core 1.0 §2", "ID トークンの payload が読めない : " + ex.GetType().Name });
                return;
            }

            const string b = "OIDC Core 1.0 §2";
            StringMember(f, "SH-IDT-2", b, p, "iss", true);
            StringMember(f, "SH-IDT-2", b, p, "sub", true);
            StringMember(f, "SH-IDT-2", b, p, "nonce", false);
            NumberMember(f, "SH-IDT-3", b, p, "exp", true);
            NumberMember(f, "SH-IDT-3", b, p, "iat", true);
            NumberMember(f, "SH-IDT-3", b, p, "auth_time", false);

            JsonElement aud;

            if (!p.TryGetProperty("aud", out aud))
            {
                f.Add(new[] { "SH-IDT-4", b, "ID トークンに aud が無い" });
            }
            else if (!(aud.ValueKind == JsonValueKind.String
                || (aud.ValueKind == JsonValueKind.Array && aud.EnumerateArray().All(a => a.ValueKind == JsonValueKind.String))))
            {
                f.Add(new[] { "SH-IDT-4", b, "ID トークンの aud が " + aud.ValueKind });
            }
        }

        /// <summary>UserInfo の応答</summary>
        private static void InspectUserInfo(JsonElement j, List<string[]> f)
        {
            StringMember(f, "SH-UI-1", "OIDC Core 1.0 §5.3.2", j, "sub", true);

            foreach (string n in new[] { "email_verified", "phone_number_verified" })
            {
                KindMember(f, "SH-UI-2", "OIDC Core 1.0 §5.1", j, n, false, JsonValueKind.True, JsonValueKind.False);
            }

            NumberMember(f, "SH-UI-2", "OIDC Core 1.0 §5.1", j, "updated_at", false);

            foreach (JsonProperty m in j.EnumerateObject())
            {
                if (m.Value.ValueKind == JsonValueKind.Null
                    || (m.Value.ValueKind == JsonValueKind.String && m.Value.GetString().Length == 0))
                {
                    f.Add(new[] { "SH-UI-3", "OIDC Core 1.0 §5.3.2（SHOULD）/ #354", "値の無いクレーム " + m.Name + " を " + m.Value.ValueKind + " で返した" });
                }
            }
        }

        /// <summary>CIBA の認証要求の受付の応答</summary>
        private static void InspectCiba(JsonElement j, List<string[]> f)
        {
            const string b = "CIBA Core 1.0 §7.3";

            if (StringMember(f, "SH-CIBA-1", b, j, "auth_req_id", true))
            {
                string id = j.GetProperty("auth_req_id").GetString();

                if (!id.All(c => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
                {
                    f.Add(new[] { "SH-CIBA-1", b, "auth_req_id に使えない文字 : " + id });
                }
            }

            NumberMember(f, "SH-CIBA-2", b, j, "expires_in", true);
            NumberMember(f, "SH-CIBA-2", b, j, "interval", false);
        }

        /// <summary>Discovery の応答</summary>
        private static void InspectDiscovery(int status, JsonElement j, List<string[]> f)
        {
            const string b = "OIDC Discovery 1.0 §3";
            Status(f, "SH-DIS-1", "OIDC Discovery 1.0 §4.2", status, 200);

            foreach (string n in new[] { "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri" })
            {
                StringMember(f, "SH-DIS-2", b, j, n, true);
            }

            foreach (string n in new[] { "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported" })
            {
                KindMember(f, "SH-DIS-2", b, j, n, true, JsonValueKind.Array);
            }

            foreach (JsonProperty m in j.EnumerateObject())
            {
                if (m.Name.EndsWith("_supported", StringComparison.Ordinal)
                    && !m.Name.StartsWith("claims_parameter", StringComparison.Ordinal)
                    && !m.Name.StartsWith("request_parameter", StringComparison.Ordinal)
                    && !m.Name.StartsWith("request_uri_parameter", StringComparison.Ordinal)
                    && m.Value.ValueKind == JsonValueKind.Array
                    && m.Value.GetArrayLength() == 0)
                {
                    f.Add(new[] { "SH-DIS-3", "OIDC Discovery 1.0 §4.2", "要素が 0 個の " + m.Name + " を返した" });
                }
            }

            foreach (string n in new[] { "claims_parameter_supported", "request_parameter_supported",
                "request_uri_parameter_supported", "require_request_uri_registration" })
            {
                KindMember(f, "SH-DIS-4", b, j, n, false, JsonValueKind.True, JsonValueKind.False);
            }
        }

        /// <summary>リダイレクトの応答</summary>
        /// <param name="res">応答</param>
        /// <returns>外れた規則（ID・根拠・実測）</returns>
        public static List<string[]> InspectRedirect(AuthZResponse res)
        {
            List<string[]> f = new List<string[]>();

            if ((int)res.StatusCode == 307)
            {
                f.Add(new[] { "SH-RED-1", "FAPI 2.0 Security Profile §5.3.2.2 / OIDC Core 1.0 §16.22",
                    "307 でリダイレクトした（" + (res.Location ?? "(Location なし)") + "）" });
            }

            if (res.Parameters == null || res.Parameters.Count == 0)
            {
                return f;
            }

            string v;

            if (res.Parameters.TryGetValue("token_type", out v))
            {
                TokenType(f, "SH-RED-2", "OIDC Core 1.0 §3.2.2.5 / RFC 9449 §5", v);
            }

            if (res.Parameters.TryGetValue("error", out v) && (v.Length == 0 || !v.All(IsErrorChar)))
            {
                f.Add(new[] { "SH-RED-3", "RFC 6749 §4.1.2.1・§4.2.2.1", "error に使えない文字 : " + Escape(v) });
            }

            if (res.Parameters.TryGetValue("error_description", out v))
            {
                string bad = new string(v.Where(c => !IsErrorChar(c)).Distinct().Take(5).ToArray());

                if (bad.Length > 0)
                {
                    f.Add(new[] { "SH-RED-3", "RFC 6749 §4.1.2.1・§4.2.2.1", "error_description に使えない文字 : " + Escape(bad) });
                }
            }

            return f;
        }

        #endregion

        #region 部品

        /// <summary>token_type は Bearer か DPoP（大文字小文字は区別しない。RFC 6749 §7.1）</summary>
        private static void TokenType(List<string[]> f, string id, string basis, string value)
        {
            if (value != null
                && !string.Equals(value, "Bearer", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(value, "DPoP", StringComparison.OrdinalIgnoreCase))
            {
                f.Add(new[] { id, basis, "token_type が " + value + "（Bearer か DPoP を期待）" });
            }
        }

        /// <summary>テスト対象の口なら、その口（/token など）を返す</summary>
        /// <param name="uri">要求の URL</param>
        /// <returns>口。対象でなければ null</returns>
        private static string EndpointOf(Uri uri)
        {
            switch (TargetPath(uri))
            {
                case "/token":
                case "/par":
                case "/userinfo":
                case "/introspect":
                case "/revoke":
                case "/ciba_authz":
                case "/device_authz":
                case "/.well-known/openid-configuration":
                    return TargetPath(uri);
                default:
                    return null;
            }
        }

        /// <summary>テスト対象への要求なら、そのパスを返す</summary>
        /// <param name="uri">要求の URL</param>
        /// <returns>パス。対象でなければ null</returns>
        private static string TargetPath(Uri uri)
        {
            string url = uri.GetLeftPart(UriPartial.Path);
            string path = null;

            foreach (TargetInfo t in TestEnv.Targets)
            {
                string baseUrl;

                //  **URL を決められない対象は飛ばす**（構成ファイルに URL が無い、構成ファイルそのものが無い）。
                //  **Linux の CI（e2e-linux）には net48 版の構成ファイルが無い**ので、読まずに例外になり、
                //  コンテナなど対象より後ろに並ぶ相手への要求が、すべて落ちていた（#494）。
                try
                {
                    baseUrl = t.BaseUrl;
                }
                catch (Exception e) when (e is InvalidOperationException || e is System.IO.FileNotFoundException)
                {
                    continue;
                }

                if (url.StartsWith(baseUrl + "/", StringComparison.OrdinalIgnoreCase))
                {
                    path = url.Substring(baseUrl.Length);
                    break;
                }
            }

            return path;
        }

        private static void Status(List<string[]> f, string id, string basis, int status, int expected)
        {
            if (status != expected)
            {
                f.Add(new[] { id, basis, "成功の状態コードが " + status + "（" + expected + " を期待）" });
            }
        }

        private static bool StringMember(List<string[]> f, string id, string basis, JsonElement j, string name, bool required)
        {
            return KindMember(f, id, basis, j, name, required, JsonValueKind.String);
        }

        private static void NumberMember(List<string[]> f, string id, string basis, JsonElement j, string name, bool required)
        {
            KindMember(f, id, basis, j, name, required, JsonValueKind.Number);
        }

        /// <summary>メンバーの有無と型を見る。在って型が合えば true</summary>
        private static bool KindMember(List<string[]> f, string id, string basis, JsonElement j, string name, bool required, params JsonValueKind[] kinds)
        {
            JsonElement v;

            if (!j.TryGetProperty(name, out v))
            {
                if (required)
                {
                    f.Add(new[] { id, basis, name + " が無い" });
                }

                return false;
            }

            if (!kinds.Contains(v.ValueKind))
            {
                f.Add(new[] { id, basis, name + " が " + v.ValueKind + "（" + string.Join("・", kinds) + " を期待）" });
                return false;
            }

            return true;
        }

        private static string Escape(string s)
        {
            StringBuilder sb = new StringBuilder();

            foreach (char c in s)
            {
                sb.Append(c < 0x20 || c > 0x7E ? "\\u" + ((int)c).ToString("X4") : c.ToString());
            }

            return sb.ToString();
        }

        #endregion
    }
}
