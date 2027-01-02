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
//* クラス名        ：IdPClient
//* クラス日本語名  ：IdPをHTTPで駆動するテスト クライアント
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/08  玄人 幸道         新規（E2Eテスト基盤）
//*  2026/09/10  玄人 幸道         Device Authorization Grant の検証画面の操作を追加（拡張仕様のテスト）
//*  2026/09/11  玄人 幸道         client_secret_basic で /token を呼ぶ TokenWithBasicAuthAsync を追加（#196）
//*  2026/09/11  玄人 幸道         汎用の HTTP 関数を「素のHTTP」へ移し、デバイス認可（/device_authz）の要求を追加
//*  2026/09/16  玄人 幸道         /2fa_result を呼ぶ TwoFactorPushResultAsync を追加（#213）
//*  2026/09/22  玄人 幸道         クライアント証明書を添えてトークン エンドポイントを呼ぶ TokenWithCertificateAsync を追加（#226）
//*  2026/09/23  玄人 幸道         クライアント証明書を添えて UserInfo を呼ぶ UserInfoWithCertificateAsync を追加
//*  2026/09/25  玄人 幸道         Discovery の issuer を引く IssuerAsync を追加（#234 の段階 1）
//*  2026/09/25  玄人 幸道         非構造化データを画面から設定する口を追加（#230）
//*  2026/09/27  玄人 幸道         Basic を符号化せずに送る口（urlEncode）を追加（#237）
//*  2026/09/27  玄人 幸道         /end_session（RP-Initiated Logout）の口を追加（#232）
//*  2026/09/28  玄人 幸道         自己テストの Device AuthZ のポーリングを押す口を追加（#246）
//*  2026/09/28  玄人 幸道         サインインをやり直せるようにした（#247 の再認証）
//*  2026/10/02  玄人 幸道         管理者でサインインする口を追加（#257）
//*  2026/10/03  玄人 幸道         テスト利用者をターゲットごとに引く（#260）
//*  2026/10/04  玄人 幸道         CORSを測る口（Origin付きGET / プリフライト）を追加（#265）
//*  2026/10/06  玄人 幸道         同意画面の許可・拒否と、同意の取り消しの操作を追加（#272 の段階 2）
//*  2026/10/07  玄人 幸道         WebAuthn の登録・認証の画面操作を追加（#137）
//*  2026/10/08  玄人 幸道         CookieNames（名前だけ）を追加（#284）
//*  2026/10/16  玄人 幸道         ヘッダを付けて GET する口を足した（#303）
//*  2026/10/17  玄人 幸道         ヘッダを付けて POST する口を追加（#305 の段階 4）
//*  2026/10/18  玄人 幸道         JSON の本文を POST する口を足した（#307 の段階 1）
//*  2026/10/28  玄人 幸道         Cookie の値を書き換える口（OverwriteCookie）を足した（#294）
//*  2026/10/30  玄人 幸道         WebAuthn の登録の段階 0 で、パスワードを送る（#294）
//*  2026/10/31  玄人 幸道         待ち時間を指定して POST する口を追加（自己テストのポーリング。#294）
//*  2026/11/08  玄人 幸道         自己テストが Cookie に置いた code_verifier を読む口を追加（#345）
//*  2026/11/09  玄人 幸道         クライアント証明書を添えて任意の口を POST する PostWithCertificateAsync を追加（device の /device_authz。#346）
//*  2026/11/11  玄人 幸道         同意画面の許可・拒否を、フォームの action（同意画面の送信の口）へ送るようにした（ConsentFormUrl。#359）
//*  2026/11/15  玄人 幸道         /userinfo に要求ヘッダを足して呼ぶ UserInfoWithHeadersAsync を足した（#384）
//*  2026/11/17  玄人 幸道         IssuerAsync の同期版 Issuer を足した（client_assertion の aud に使う。#398）
//*  2026/11/21  玄人 幸道         サインインの画面から ReturnUrl で戻る SignInViaSignInPageAsync を足した（#413）
//*  2026/11/23  玄人 幸道         PostWithCertificateAsync に、要求ヘッダ（DPoP など）を足せるようにした（#423）
//*  2026/11/24  玄人 幸道         DPoP の証明を添えてトークン エンドポイントを呼ぶ TokenWithDPoPAsync を足した（#429）
//*  2026/11/27  玄人 幸道         画面の言語を日本語にする（Accept-Language: ja-JP。英語の OS の GitHub Actions のランナーでも、画面の文言で見分けるテストが通るように。#348）
//*  2026/12/04  玄人 幸道         すべての JSON の応答に、口ごとの形の規則（ResponseShape）を当てる（#469）
//*  2026/12/04  玄人 幸道         リダイレクトの応答にも形の規則を当てる（#469 の作業 5）
//*  2026/12/08  玄人 幸道         DPoP に縛られた access_token で /userinfo を呼ぶ口（UserInfoWithDPoPAsync）を足した（#499）
//*  2026/12/08  玄人 幸道         client_assertion で /ciba_authz を呼ぶ口（CibaAuthorizeWithClientAssertionAsync）と ClientAssertion を足した（#501）
//*  2026/12/09  玄人 幸道         自己テストの FAPI2 の PAR のボタンから、認可へ進む URL を取り出す口（StartFapi2ParSelfTestAsync）を足した（#497）
//*  2026/12/11  玄人 幸道         本文とヘッダを指定して送る口（SendRawAsync）を足した（#488）
//*  2026/12/13  玄人 幸道         ID 連携の途中の状態の Cookie の値を読む口（IdFederationStateCookie）を足した（#533）
//*  2026/12/13  玄人 幸道         すべての応答の SAML2 の自動送信フォームに、形の規則（Saml2ResponseShape）を当てる（#484）
//*  2026/12/13  玄人 幸道         ほかのブラウザの Cookie をすべて写す口（CopyCookiesFrom）を足した（#535）
//*  2026/12/15  玄人 幸道         SignInAsync の既定の利用者を替える DefaultUserName を足した（使い捨ての利用者。#559）
//*  2026/12/17  玄人 幸道         /2fa_result にサインインの試みの値（attempt）を添えて送る口を足した（#560）
//*  2026/12/17  玄人 幸道         受けた Set-Cookie の名前と属性（値を除く）を控える口（SetCookiesSeen）を足した（#566）
//*  2026/12/18  玄人 幸道         サインアウトの口（SignOutAsync）を足した（/Account/Logout は偽造防止のトークン付きの POST だけで受ける。#568）
//*  2027/01/02  玄人 幸道         OP のセッションの Cookie の値を読む口（OpSessionCookie）を追加（#647）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace MultiPurposeAuthSite.Tests.E2E.Infrastructure
{
    /// <summary>
    /// IdPをHTTPで駆動する。
    ///
    /// 実装側のクラス（CmnEndpoints / Helper など）を参照しない。
    /// テストがブラックボックスであることを保つため、リクエストの組み立ても
    /// 応答の解析も、このクラスが独立して行う。
    ///
    /// ※ トークン・client_secret・パスワードを標準出力へ出さないこと。
    /// </summary>
    public sealed class IdPClient : IDisposable
    {
        /// <summary>__RequestVerificationToken の抽出</summary>
        private static readonly Regex AntiforgeryRegex = new Regex(
            "name=\"__RequestVerificationToken\"[^>]*value=\"(?<value>[^\"]+)\"",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private readonly HttpClientHandler _handler;
        private readonly HttpClient _http;

        /// <summary>応答を見る中継（SAML2 の形の規則を当てる。#484）</summary>
        private readonly Saml2ShapeHandler _shape;

        /// <summary>受けた Set-Cookie（値を除く。#566）</summary>
        private readonly List<string> _setCookiesSeen = new List<string>();

        /// <summary>
        /// これまでに受けたすべての応答の `Set-Cookie` を、**値を除いて**（`名前; 属性…`）受けた順に返す（#566）。
        /// </summary>
        /// <remarks>
        /// **Cookie の属性（`Secure`・`HttpOnly`・`SameSite`・`Path`）と名前の接頭辞を測る**ために在る（ASVS 5.0.0 3.3。`RT-566.*`）。
        /// `CookieContainer` は属性の一部（`SameSite`）を持たないので、応答のヘッダから拾う。**値は返さない**（`CookieNames` と同じ考え）。
        /// </remarks>
        public IReadOnlyList<string> SetCookiesSeen
        {
            get
            {
                lock (this._setCookiesSeen)
                {
                    return this._setCookiesSeen.ToList();
                }
            }
        }

        /// <summary>Set-Cookie を、値を除いて控える（#566）</summary>
        /// <param name="res">応答</param>
        private void RecordSetCookies(HttpResponseMessage res)
        {
            IEnumerable<string> values;

            if (!res.Headers.TryGetValues("Set-Cookie", out values))
            {
                return;
            }

            lock (this._setCookiesSeen)
            {
                foreach (string v in values)
                {
                    int eq = v.IndexOf('=');
                    int semi = v.IndexOf(';');
                    string name = (0 <= eq) ? v.Substring(0, eq).Trim() : v.Trim();
                    string attributes = (0 <= semi) ? v.Substring(semi) : "";
                    this._setCookiesSeen.Add(name + attributes);
                }
            }
        }

        /// <summary>テスト対象</summary>
        public TargetInfo Target { get; }

        /// <summary>構成ファイル</summary>
        public AppConfig Config
        {
            get { return this.Target.Config; }
        }

        /// <summary>サインイン済みか</summary>
        public bool IsSignedIn { get; private set; }

        /// <summary>
        /// `SignInAsync()`（利用者を渡さない）と `SignInViaSignInPageAsync` でサインインする利用者。**null ならテスト利用者**（`TestEnv.TestUserName`）。
        /// **サインアウトするテストは、使い捨ての利用者にする**（`ThrowawayUser`。#559）
        /// </summary>
        public string DefaultUserName { get; set; }

        /// <summary>
        /// いま持っている Cookie の名前（#284）。**値は返さない。**
        /// </summary>
        /// <remarks>
        /// **ブラウザが持っている状態そのもの**を見る（`CookieContainer`）。
        /// **`Set-Cookie` を拾い集めるのでは足りない** —
        /// **認証 Cookie はサインインの POST の応答で来る**ので、
        /// その応答を観測していないと漏れる（#284 で踏んだ）。
        ///
        /// **値は返さない。** 名前だけで足りる用途（衝突の検出）のために在る。
        /// </remarks>
        public IEnumerable<string> CookieNames
        {
            get
            {
                List<string> names = new List<string>();

                foreach (Cookie cookie in this._handler.CookieContainer.GetCookies(
                    new Uri(this.Target.BaseUrl)))
                {
                    names.Add(cookie.Name);
                }

                return names;
            }
        }

        /// <summary>
        /// ブラウザが持っている Cookie の値を、書き換える（#294）。
        /// </summary>
        /// <param name="nameSuffix">Cookie の名前の末尾（配備の接頭辞 `CookieNamePrefix` を除いた名前）</param>
        /// <param name="value">値</param>
        /// <remarks>
        /// **利用者がブラウザで Cookie を書き換えることを、まねる**ために在る
        /// （`auth_time` や再認証の印を、平文の値に差し替えても効かないことを測る。`RT-294.17` / `.18`）。
        /// **名前は末尾で探す**（接頭辞は配備で変わる）。**無ければ、接頭辞なしの名前で足す。**
        /// </remarks>
        public void OverwriteCookie(string nameSuffix, string value)
        {
            Uri uri = new Uri(this.Target.BaseUrl);
            string name = nameSuffix;
            string path = "/";

            foreach (Cookie cookie in this._handler.CookieContainer.GetCookies(uri))
            {
                if (cookie.Name.EndsWith(nameSuffix, StringComparison.Ordinal))
                {
                    name = cookie.Name;
                    path = cookie.Path;
                }
            }

            this._handler.CookieContainer.Add(uri, new Cookie(name, value, path));
        }

        /// <summary>
        /// 自己テストのスターターが Cookie に置いた code_verifier を読む（#345）。
        /// </summary>
        /// <returns>code_verifier（無ければ空）</returns>
        /// <remarks>
        /// **自己テストの FAPI2 のボタンは、PKCE（S256）を使う**（#345）。
        /// そのボタンで認可コードだけを取り、**引き換えはテストが自分で行う**ケース（`RT-238.4`・`RT-239.5`）は、
        /// **`code_verifier` も送らないと引き換えられない**（RFC 7636 §4.6）。
        /// **自己テストは `code_verifier` を Cookie `test_code_verifier`（平文）にも置く**（`SaveOAuth2Params`）ので、それを読む。
        ///
        /// **ほかの Cookie の値は読ませない**（`CookieNames` が値を返さないのと同じ考え）。
        /// </remarks>
        public string SelfTestCodeVerifier()
        {
            foreach (Cookie cookie in this._handler.CookieContainer.GetCookies(new Uri(this.Target.BaseUrl)))
            {
                if (cookie.Name.EndsWith("test_code_verifier", StringComparison.Ordinal))
                {
                    return cookie.Value ?? "";
                }
            }

            return "";
        }

        /// <summary>
        /// ID 連携を始めたときに、下流が書いた途中の状態の Cookie（`id_federation_state`）の値を読む（#533）。
        /// </summary>
        /// <returns>値（無ければ空）</returns>
        /// <remarks>
        /// **同じ応答の送り直しを、Cookie ごと写して測る**ために在る（SAML Profiles §4.1.4.5。`RT-533.1`）。
        /// 戻りの ACS は、最初に読んだときにこの Cookie をブラウザから消す（値を写した別のブラウザは、まだ送れる）。
        /// 写した値を別のブラウザに入れるのは `OverwriteCookie`。**ほかの Cookie の値は読ませない**（`SelfTestCodeVerifier` と同じ考え）。
        /// </remarks>
        public string IdFederationStateCookie()
        {
            foreach (Cookie cookie in this._handler.CookieContainer.GetCookies(new Uri(this.Target.BaseUrl)))
            {
                if (cookie.Name.EndsWith("id_federation_state", StringComparison.Ordinal))
                {
                    return cookie.Value ?? "";
                }
            }

            return "";
        }

        /// <summary>
        /// OP のセッションの Cookie（`op_session`）の値を読む（#647）。
        /// </summary>
        /// <returns>値（無ければ空）</returns>
        /// <remarks>
        /// **値の形（暗号論的な乱数の 160 ビット）を測る**ために在る（`RT-647.1`）。
        /// **ほかの Cookie の値は読ませない**（`IdFederationStateCookie` と同じ考え）。
        /// </remarks>
        public string OpSessionCookie()
        {
            foreach (Cookie cookie in this._handler.CookieContainer.GetCookies(new Uri(this.Target.BaseUrl)))
            {
                if (cookie.Name.EndsWith("op_session", StringComparison.Ordinal))
                {
                    return cookie.Value ?? "";
                }
            }

            return "";
        }

        /// <summary>
        /// ほかのブラウザ（IdPClient）が持つ Cookie を、すべてこちらへ写す（同じ名前は上書きする。#535）。
        /// </summary>
        /// <param name="other">写す元</param>
        /// <remarks>
        /// **SP のサイトからの POST（認証 Cookie が付かない）を、同じブラウザで受けたことをまねる**ために在る（`RT-535.4`）。
        /// **HttpClient は `SameSite` を見ない**ので、同じブラウザでは「認証 Cookie の付かない POST」を作れない。
        /// そこで、**Cookie の無いブラウザで POST を送り、その応答が書いた Cookie（預けた要求・再認証の印など）を、すべてサインイン済みのブラウザへ写す**
        /// （本物のブラウザは、応答が書いた Cookie をすべて持つ。1 つだけ写すと、ほかの Cookie の効き目を測れない）。
        /// </remarks>
        public void CopyCookiesFrom(IdPClient other)
        {
            Uri uri = new Uri(this.Target.BaseUrl);

            foreach (Cookie cookie in other._handler.CookieContainer.GetCookies(uri))
            {
                this._handler.CookieContainer.Add(uri, new Cookie(cookie.Name, cookie.Value, cookie.Path));
            }
        }

        /// <summary>コンストラクタ</summary>
        /// <param name="target">テスト対象</param>
        public IdPClient(TargetInfo target)
        {
            this.Target = target;

            this._handler = new HttpClientHandler();
            this._handler.CookieContainer = new CookieContainer();
            this._handler.UseCookies = true;

            // 認可応答のLocationを観測したいので、自動追跡しない。
            this._handler.AllowAutoRedirect = false;

            // 開発用の自己署名証明書を許容する。
            this._handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

            this._shape = new Saml2ShapeHandler(this._handler, this.RecordSetCookies);
            this._http = new HttpClient(this._shape, false);
            this._http.Timeout = TimeSpan.FromSeconds(60);
            IdPClient.UseJapanese(this._http);
        }

        /// <summary>画面の言語を日本語にする（Accept-Language: ja-JP。#348）</summary>
        /// <param name="http">HttpClient</param>
        /// <remarks>
        /// **テストは画面の文言を日本語で見分ける**（「エラーが発生しました」など）。リソースの既定（ニュートラル）は英語。
        /// **net48 版は `uiCulture="auto"` で、要求の Accept-Language に従う**ので、OS の表示言語が英語の機械
        /// （GitHub Actions のランナー）でも日本語にそろえる。**net10.0 版は要求の言語を見ない**ので、
        /// test.ps1 が起動のフック（MtlsTestHook。環境変数 MPAS_TEST_UI_CULTURE）で表示の言語を ja-JP にする。
        /// </remarks>
        private static void UseJapanese(HttpClient http)
        {
            http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("ja-JP");
        }

        /// <summary>Dispose</summary>
        public void Dispose()
        {
            this._http.Dispose();
            this._shape.Dispose();
            this._handler.Dispose();
        }

        #region Discovery

        /// <summary>Discovery が広告する issuer（キャッシュする）</summary>
        private string _issuer;

        /// <summary>
        /// OP の Issuer Identifier を、Discovery から引く。
        /// </summary>
        /// <returns>issuer</returns>
        /// <remarks>
        /// **テストに値を書かない。** issuer は設定キー（IssuerId）で決まり、
        /// **待ち受けている URL とは別の値**（既定は https://ssoauth.opentouryo.com）。
        /// CIBA の認証要求の aud は、この値でなければならない（CIBA Core 7.1.1。#234）。
        /// </remarks>
        public async Task<string> IssuerAsync()
        {
            if (string.IsNullOrEmpty(this._issuer))
            {
                JsonResponse res = await this.GetJsonAsync("/.well-known/openid-configuration");
                this._issuer = res.String("issuer");
            }

            return this._issuer;
        }

        /// <summary>
        /// OP の Issuer Identifier（`IssuerAsync` の同期版。#398）。
        /// </summary>
        /// <returns>issuer</returns>
        /// <remarks>
        /// **client_assertion の aud に使う**（クライアント認証は issuer だけを受ける。RFC 10070 §4）。
        /// 同期のヘルパーから呼ぶための版（xUnit は同期コンテキストを持たないので、待っても塞がらない）。
        /// </remarks>
        public string Issuer()
        {
            return this.IssuerAsync().GetAwaiter().GetResult();
        }

        #endregion

        /// <summary>
        /// 応答を見る中継。**HTML の応答に SAML2 の自動送信フォームが在れば、形の規則を当てる**（#484。`ResponseShape.CheckSaml2Form`）。
        /// </summary>
        /// <remarks>
        /// **IdP が `<Response>` を返す口は、`/saml2request` だけではない**（サインインの後の続き（#448）・ReturnUrl の戻りなど）ので、
        /// 口ではなく、すべての応答で見る。本文は読み直せるよう、先に溜める。
        /// </remarks>
        private sealed class Saml2ShapeHandler : DelegatingHandler
        {
            /// <summary>応答を受けたときに呼ぶ（Set-Cookie を控える。#566）</summary>
            private readonly Action<HttpResponseMessage> _onResponse;

            /// <summary>コンストラクタ</summary>
            /// <param name="inner">HttpClientHandler（Cookie を持つ）</param>
            /// <param name="onResponse">応答を受けたときに呼ぶ（#566）</param>
            public Saml2ShapeHandler(HttpMessageHandler inner, Action<HttpResponseMessage> onResponse) : base(inner)
            {
                this._onResponse = onResponse;
            }

            /// <summary>SendAsync</summary>
            /// <param name="request">要求</param>
            /// <param name="cancellationToken">CancellationToken</param>
            /// <returns>応答</returns>
            protected override async Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request, System.Threading.CancellationToken cancellationToken)
            {
                HttpResponseMessage res = await base.SendAsync(request, cancellationToken);

                this._onResponse?.Invoke(res);

                if (res.Content != null && res.Content.Headers.ContentType != null
                    && res.Content.Headers.ContentType.MediaType == "text/html")
                {
                    await res.Content.LoadIntoBufferAsync();
                    ResponseShape.CheckSaml2Form(request.RequestUri, await res.Content.ReadAsStringAsync());
                }

                return res;
            }
        }

        #region 素のHTTP

        /// <summary>GET</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <returns>応答</returns>
        public Task<HttpResponseMessage> GetAsync(string pathOrUrl)
        {
            return this._http.GetAsync(this.Absolute(pathOrUrl));
        }

        /// <summary>ヘッダを付けて GET する（#303。`If-None-Match` を送るため）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="headers">足すヘッダ（値が空の項目は送らない）</param>
        /// <returns>応答</returns>
        public Task<HttpResponseMessage> GetAsync(
            string pathOrUrl, IDictionary<string, string> headers)
        {
            HttpRequestMessage req = new HttpRequestMessage(
                HttpMethod.Get, this.Absolute(pathOrUrl));

            if (headers != null)
            {
                foreach (KeyValuePair<string, string> h in headers)
                {
                    if (!string.IsNullOrEmpty(h.Value))
                    {
                        //  **検証を通さずに足す**（`If-None-Match` のような、
                        //    形式の厳しいヘッダをそのまま送るため）。
                        req.Headers.TryAddWithoutValidation(h.Key, h.Value);
                    }
                }
            }

            return this._http.SendAsync(req);
        }

        /// <summary>POST（application/x-www-form-urlencoded）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="form">フォーム</param>
        /// <returns>応答</returns>
        public Task<HttpResponseMessage> PostFormAsync(
            string pathOrUrl, IDictionary<string, string> form)
        {
            // 値が null の項目は送らない（「送らない」と「空で送る」を区別するため）。
            List<KeyValuePair<string, string>> items = new List<KeyValuePair<string, string>>();

            foreach (KeyValuePair<string, string> item in form)
            {
                if (item.Value != null)
                {
                    items.Add(item);
                }
            }

            return this._http.PostAsync(this.Absolute(pathOrUrl), new FormUrlEncodedContent(items));
        }

        /// <summary>POST（application/x-www-form-urlencoded）。待ち時間を指定する（#294）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="form">フォーム</param>
        /// <param name="timeout">待ち時間</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **既定の 60 秒より長く待つ要求のため**（自己テストのポーリングは、サーバが最大 60 秒待つ）。
        /// **`HttpClient.Timeout` は最初の要求の後は変えられない**ので、**同じハンドラ（Cookie）で別の HttpClient を作る。**
        /// </remarks>
        public async Task<HttpResponseMessage> PostFormAsync(
            string pathOrUrl, IDictionary<string, string> form, TimeSpan timeout)
        {
            using (HttpClient http = new HttpClient(this._shape, false))
            {
                http.Timeout = timeout;
                IdPClient.UseJapanese(http);
                return await http.PostAsync(this.Absolute(pathOrUrl), new FormUrlEncodedContent(form));
            }
        }

        /// <summary>
        /// 本文とヘッダを指定して送る（#488。読めない入力を送るため）。
        /// </summary>
        /// <param name="method">HTTP メソッド</param>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="content">本文（null なら付けない）</param>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。**検証を通さずに足す**。出力しないこと）</param>
        /// <param name="headers">足すヘッダ（null なら足さない。**検証を通さずに足す**。`DPoP` の証明など）</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **同じ名前のフォームの値を 2 回送る・崩れた Authorization ヘッダを送る**ために在る。
        /// ほかの口は、辞書を受けるので同じ名前を並べられず、ヘッダも決まった形で組み立てる。
        /// </remarks>
        public Task<HttpResponseMessage> SendRawAsync(
            HttpMethod method, string pathOrUrl, HttpContent content, string authorization,
            IDictionary<string, string> headers = null)
        {
            HttpRequestMessage req = new HttpRequestMessage(method, this.Absolute(pathOrUrl));
            req.Content = content;

            if (authorization != null)
            {
                req.Headers.TryAddWithoutValidation("Authorization", authorization);
            }

            if (headers != null)
            {
                foreach (KeyValuePair<string, string> h in headers)
                {
                    req.Headers.TryAddWithoutValidation(h.Key, h.Value);
                }
            }

            return this._http.SendAsync(req);
        }

        /// <summary>POST（同じ名前を複数送る）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="form">組の並び</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **同じ名前のチェックボックスを並べる画面**（`/Manage/RemoveWebAuthnData`）は、
        /// **選んだ数だけ同名の値を送る**ので、辞書では表せない（#277 の段階 7）。
        /// </remarks>
        public Task<HttpResponseMessage> PostFormAsync(
            string pathOrUrl, IEnumerable<KeyValuePair<string, string>> form)
        {
            return this._http.PostAsync(this.Absolute(pathOrUrl), new FormUrlEncodedContent(form));
        }

        /// <summary>
        /// 本文をそのままPOSTする（PARエンドポイントは text/plain で JWS を受ける）。
        /// </summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="body">本文</param>
        /// <returns>JsonResponse</returns>
        public async Task<JsonResponse> PostTextAsync(string pathOrUrl, string body)
        {
            StringContent content = new StringContent(body, Encoding.UTF8, "text/plain");
            HttpResponseMessage res = await this._http.PostAsync(this.Absolute(pathOrUrl), content);

            return await ToJsonResponseAsync(res);
        }

        /// <summary>
        /// JSON の本文を、Authorization ヘッダを付けて POST する（#307 の段階 1）
        /// </summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="json">本文（JSON の文字列。null なら本文を付けない）</param>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **動的クライアント登録（RFC 7591 §3.1）は `application/json` を受ける。**
        /// **フォームではない**ので、`PostJsonWithAuthorizationAsync`（フォームを送る口）
        /// とは別に用意してある。
        /// </remarks>
        public Task<JsonResponse> PostJsonBodyWithAuthorizationAsync(
            string pathOrUrl, string json, string authorization)
        {
            return this.SendJsonBodyWithAuthorizationAsync(
                HttpMethod.Post, pathOrUrl, json, authorization);
        }

        /// <summary>
        /// メソッドを選んで、JSON の本文と Authorization ヘッダを付けて送る（#307 の段階 2）
        /// </summary>
        /// <param name="method">HTTP メソッド（GET / PUT / DELETE / POST）</param>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="json">本文（JSON の文字列。null なら本文を付けない）</param>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **クライアント登録の管理 API（RFC 7592）は、同じ URL を
        /// `GET` / `PUT` / `DELETE` で叩く。**
        /// **`HttpClient` の `GetAsync` / `PutAsync` では Authorization を付けられない**ので、
        /// **要求を組み立てて送る。**
        /// </remarks>
        public async Task<JsonResponse> SendJsonBodyWithAuthorizationAsync(
            HttpMethod method, string pathOrUrl, string json, string authorization)
        {
            HttpRequestMessage req = new HttpRequestMessage(method, this.Absolute(pathOrUrl));

            if (json != null)
            {
                req.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            if (authorization != null)
            {
                req.Headers.TryAddWithoutValidation("Authorization", authorization);
            }

            HttpResponseMessage res = await this._http.SendAsync(req);

            return await ToJsonResponseAsync(res);
        }

        /// <summary>Origin を付けて GET する（CORS を測るため。#265）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="origin">Origin ヘッダの値</param>
        /// <returns>応答</returns>
        public Task<HttpResponseMessage> GetWithOriginAsync(string pathOrUrl, string origin)
        {
            HttpRequestMessage req = new HttpRequestMessage(
                HttpMethod.Get, this.Absolute(pathOrUrl));

            req.Headers.Add("Origin", origin);

            return this._http.SendAsync(req);
        }

        /// <summary>CORS のプリフライト（OPTIONS）を送る（#265）</summary>
        /// <param name="pathOrUrl">パス（/始まり）または絶対URL</param>
        /// <param name="origin">Origin ヘッダの値</param>
        /// <param name="method">Access-Control-Request-Method（叩きたいメソッド）</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **`Access-Control-Request-Method` は、実際に叩くメソッドを入れること。**
        /// ASP.NET Core は**この値で経路を選ぶ**ので、
        /// GET だけの口に `POST` を書くと、**経路が当たらず 404 になる**（実測で踏んだ）。
        /// </remarks>
        public Task<HttpResponseMessage> PreflightAsync(
            string pathOrUrl, string origin, string method)
        {
            HttpRequestMessage req = new HttpRequestMessage(
                HttpMethod.Options, this.Absolute(pathOrUrl));

            req.Headers.Add("Origin", origin);
            req.Headers.Add("Access-Control-Request-Method", method);
            req.Headers.Add("Access-Control-Request-Headers", "authorization,content-type");

            return this._http.SendAsync(req);
        }

        /// <summary>応答の Access-Control-Allow-Origin（無ければ空）（#265）</summary>
        /// <param name="res">応答</param>
        /// <returns>値（無ければ空）</returns>
        public static string AllowOrigin(HttpResponseMessage res)
        {
            if (res == null
                || !res.Headers.Contains("Access-Control-Allow-Origin"))
            {
                return "";
            }

            return string.Join(",", res.Headers.GetValues("Access-Control-Allow-Origin"));
        }

        /// <summary>JSONを返すエンドポイントをGETする</summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <returns>JsonResponse</returns>
        public async Task<JsonResponse> GetJsonAsync(string pathOrUrl)
        {
            HttpResponseMessage res = await this.GetAsync(pathOrUrl);
            return await ToJsonResponseAsync(res);
        }

        /// <summary>JSONを返すエンドポイントをPOSTする</summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="form">フォーム</param>
        /// <returns>JsonResponse</returns>
        public async Task<JsonResponse> PostJsonAsync(
            string pathOrUrl, IDictionary<string, string> form)
        {
            HttpResponseMessage res = await this.PostFormAsync(pathOrUrl, form);
            return await ToJsonResponseAsync(res);
        }

        /// <summary>ヘッダを付けて、JSONを返すエンドポイントをPOSTする</summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="headers">足すヘッダ（値が空の項目は送らない）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **`X-Forwarded-For` を送るため**（#305 の段階 4）。
        /// **送信元ごとの数えを、1 台のホストから測る**のに使う（`RT-305.7`）。
        /// **net10.0 版が `UseForwardedHeaders` を有効にしている配備でだけ効く。**
        /// </remarks>
        public async Task<JsonResponse> PostJsonAsync(
            string pathOrUrl, IDictionary<string, string> form,
            IDictionary<string, string> headers)
        {
            HttpRequestMessage req = new HttpRequestMessage(
                HttpMethod.Post, this.Absolute(pathOrUrl));

            // 値が null の項目は送らない（PostFormAsync と同じ）。
            List<KeyValuePair<string, string>> items = new List<KeyValuePair<string, string>>();

            foreach (KeyValuePair<string, string> item in form)
            {
                if (item.Value != null)
                {
                    items.Add(item);
                }
            }

            req.Content = new FormUrlEncodedContent(items);

            if (headers != null)
            {
                foreach (KeyValuePair<string, string> h in headers)
                {
                    if (!string.IsNullOrEmpty(h.Value))
                    {
                        //  **検証を通さずに足す**（`GetAsync` のヘッダ版と同じ）。
                        req.Headers.TryAddWithoutValidation(h.Key, h.Value);
                    }
                }
            }

            HttpResponseMessage res = await this._http.SendAsync(req);

            return await ToJsonResponseAsync(res);
        }

        /// <summary>
        /// JSONを返すエンドポイントに、client_secret_basic（Authorization ヘッダ）で POST する。
        /// client_id / client_secret はフォームに入れない。
        /// </summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret（出力しないこと）</param>
        /// <param name="urlEncode">RFC 6749 §2.3.1 の符号化を行うか（既定 : 行う）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **符号化しない口（urlEncode=false）は、#237 で足した。**
        /// 符号化しないクライアント（配備済みの Open棟梁 など）も受けられることを測るため。
        /// 英数字だけの秘密では、どちらも同じヘッダになる。
        /// </remarks>
        public Task<JsonResponse> PostJsonWithBasicAuthAsync(
            string pathOrUrl, IDictionary<string, string> form,
            string clientId, string clientSecret, bool urlEncode = true)
        {
            // RFC 6749 2.3.1 : form-urlencode してから ":" で繋ぎ、BASE64 にする。
            string credential = urlEncode
                ? WebUtility.UrlEncode(clientId) + ":" + WebUtility.UrlEncode(clientSecret)
                : clientId + ":" + clientSecret;

            return this.PostJsonWithAuthorizationAsync(pathOrUrl, form,
                "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(credential)));
        }

        /// <summary>JSONを返すエンドポイントに、Authorization ヘッダを付けて POST する</summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        public async Task<JsonResponse> PostJsonWithAuthorizationAsync(
            string pathOrUrl, IDictionary<string, string> form, string authorization)
        {
            List<KeyValuePair<string, string>> items = new List<KeyValuePair<string, string>>();

            foreach (KeyValuePair<string, string> item in form)
            {
                if (item.Value != null)
                {
                    items.Add(item);
                }
            }

            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, this.Absolute(pathOrUrl));
            req.Content = new FormUrlEncodedContent(items);

            if (authorization != null)
            {
                req.Headers.TryAddWithoutValidation("Authorization", authorization);
            }

            HttpResponseMessage res = await this._http.SendAsync(req);
            return await ToJsonResponseAsync(res);
        }

        /// <summary>HttpResponseMessage を JsonResponse に変換する</summary>
        /// <param name="res">応答</param>
        /// <returns>JsonResponse</returns>
        public static async Task<JsonResponse> ToJsonResponseAsync(HttpResponseMessage res)
        {
            JsonResponse result = new JsonResponse();
            result.StatusCode = res.StatusCode;
            result.ContentType = (res.Content.Headers.ContentType == null)
                ? null : res.Content.Headers.ContentType.MediaType;
            result.Body = await res.Content.ReadAsStringAsync();

            // 応答ヘッダを拾う。Cache-Control のように、
            // 本文ではなくヘッダで確かめる項目がある（RFC 6749 §5.1）。
            result.Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, IEnumerable<string>> h in res.Headers)
            {
                result.Headers[h.Key] = string.Join(", ", h.Value);
            }

            foreach (KeyValuePair<string, IEnumerable<string>> h in res.Content.Headers)
            {
                result.Headers[h.Key] = string.Join(", ", h.Value);
            }

            try
            {
                using (JsonDocument doc = JsonDocument.Parse(result.Body))
                {
                    result.Json = doc.RootElement.Clone();
                    result.IsJson = true;
                }
            }
            catch (JsonException)
            {
                result.IsJson = false;
            }

            // 口ごとの形の規則を当てる（#469。外れたものは、いまのテストの報告に書く）。
            ResponseShape.Check(
                (res.RequestMessage == null) ? null : res.RequestMessage.RequestUri, result);

            return result;
        }

        /// <summary>相対パスを絶対URLにする</summary>
        /// <param name="pathOrUrl">パスまたはURL</param>
        /// <returns>絶対URL</returns>
        private string Absolute(string pathOrUrl)
        {
            if (pathOrUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                || pathOrUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                return pathOrUrl;
            }

            return this.Target.Url(pathOrUrl);
        }

        /// <summary>
        /// Discovery文書が返すURLを、テスト対象が実際に待ち受けているURLに読み替える。
        ///
        /// issuer や各エンドポイントは OAuth2AuthorizationServerEndpointsRootURI（構成ファイル）
        /// から組み立てられる。開発環境では、そこに書かれたURLと実際の待ち受けURLが
        /// 一致しないことがある（例: 構成は https://localhost:44300/MultiPurposeAuthSite、
        /// 実際は dotnet run の http://localhost:5099）。
        ///
        /// テストは「実際に動いているサイト」を叩きたいので、ここで前方一致の置換をする。
        /// </summary>
        /// <param name="url">Discovery文書が返したURL</param>
        /// <returns>テスト対象のURL</returns>
        public string ToLocalUrl(string url)
        {
            if (string.IsNullOrEmpty(url))
            {
                return url;
            }

            // サーバ側とクライアント側でルートURIが分かれている。
            string[] keys = new string[]
            {
                "OAuth2AuthorizationServerEndpointsRootURI",
                "OAuth2ClientEndpointsRootURI"
            };

            foreach (string key in keys)
            {
                string root = this.Config.Get(key);

                if (string.IsNullOrEmpty(root))
                {
                    continue;
                }

                root = root.TrimEnd('/');

                if (url.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    return this.Target.BaseUrl + url.Substring(root.Length);
                }
            }

            return url;
        }

        #endregion

        #region サインイン

        /// <summary>
        /// 指定した利用者でサインインする（省略時はテスト ユーザ）。
        /// UserStoreType=mem のとき、利用者は初回アクセスで作成される。
        ///
        /// **2 人目の利用者も、同じパスワード（TestUserPWD）で作られる。**
        /// 認証サイトは IsDebug のとき super_tanaka / tanaka を作る
        /// （**ターゲットごとに接尾辞が付く**。#260）
        /// （AccountController の CreateData）。EX-8.4 は、その 2 人目を使う。
        /// </summary>
        /// <param name="userName">サインインする利用者（null ならテスト ユーザ）</param>
        /// <param name="force">
        /// **サインイン済みでも、もう一度サインインする**（#247）。
        /// サーバ側がサインアウトさせた後（`max_age` の再認証）は、
        /// こちらの `IsSignedIn` だけが残るため、これで押し切る。
        /// </param>
        /// <returns>Task</returns>
        public async Task SignInAsync(string userName = null, bool force = false)
        {
            if (this.IsSignedIn && !force)
            {
                return;
            }

            await this.SignInCoreAsync(
                userName ?? this.DefaultUserName ?? TestEnv.TestUserName(this.Target.Key), this.Config.Get("TestUserPWD"));
        }

        /// <summary>
        /// 管理者（AdministratorUID）でサインインする（#257）。
        /// </summary>
        /// <returns>Task</returns>
        /// <remarks>
        /// **利用者・ロールの管理画面は `SystemAdmin` ロールを要求する**
        /// （`UsersAdminController` の `Authorize`）。
        /// **雛形のテスト利用者（super_tanaka…）は `User` / `Admin` しか持たない**ので、
        /// 管理画面を測るには、こちらで入る必要がある。
        ///
        /// **利用者名はメアドの「@」より前**（#151 の段階 3 で、そう作られる）。
        /// **パスワードは構成ファイルから読む**（`AdministratorPWD`。**値は出力しない**）。
        ///
        /// **サインイン済みでも、入り直す**（別の利用者で入っていることがあるため）。
        /// </remarks>
        public async Task SignInAsAdministratorAsync()
        {
            string uid = this.Config.Get("AdministratorUID") ?? "";
            int at = uid.IndexOf('@');

            await this.SignInCoreAsync(
                (at > 0) ? uid.Substring(0, at) : uid, this.Config.Get("AdministratorPWD"));
        }

        /// <summary>
        /// 利用者名とパスワードを指定してサインインする。**入れなくても例外にしない**（#277 の段階 7）。
        /// </summary>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>入れたら true</returns>
        /// <remarks>
        /// **「入れないこと」を測る**ために要る
        /// （属性を変えた後に、**古い値では入れない**ことを押さえる）。
        /// **`SignInAsync` は入れなければ例外にする**ので、そちらでは測れない。
        /// </remarks>
        public async Task<bool> TrySignInAsync(string userName, string password)
        {
            try
            {
                await this.SignInCoreAsync(userName, password);

                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        /// <summary>サインインの本体（利用者名とパスワードを指定する）</summary>
        /// <param name="userName">利用者名</param>
        /// <param name="password">パスワード</param>
        /// <returns>Task</returns>
        private async Task SignInCoreAsync(string userName, string password)
        {
            HttpResponseMessage get = await this.GetAsync("/Account/Login");
            string html = await get.Content.ReadAsStringAsync();

            Match m = AntiforgeryRegex.Match(html);
            if (!m.Success)
            {
                throw new InvalidOperationException(
                    "ログイン画面から __RequestVerificationToken を取得できませんでした（HTTP "
                    + (int)get.StatusCode + "）。");
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", m.Groups["value"].Value },
                { "Email", userName },
                { "Password", password },
                { "RememberMe", "false" },
                { "submitButtonName", "normal_signin" }
            };

            HttpResponseMessage post = await this.PostFormAsync("/Account/Login", form);

            // 成功時はリダイレクト。失敗時はログイン画面を再表示（HTTP 200）。
            if (post.StatusCode != HttpStatusCode.Found
                && post.StatusCode != HttpStatusCode.Redirect
                && post.StatusCode != HttpStatusCode.SeeOther)
            {
                throw new InvalidOperationException(
                    "サインインに失敗しました（HTTP " + (int)post.StatusCode
                    + "、利用者 " + userName
                    + "）。構成ファイルの利用者名とパスワードを確認してください。");
            }

            this.IsSignedIn = true;
        }

        /// <summary>
        /// サインインの画面へのリダイレクトから、ブラウザと同じ形でサインインし、戻り先を返す（#413）。
        /// </summary>
        /// <param name="toSignIn">サインインの画面へリダイレクトした応答（認可要求など）</param>
        /// <returns>サインインの後のリダイレクト先（戻り先。入れなければ例外）</returns>
        /// <remarks>
        /// **サインインの画面を開き、画面が持つ `ReturnUrl` をそのまま送り返す**（利用者がブラウザでサインインするのと同じ）。
        /// **`SignInAsync` は `ReturnUrl` を持たずにサインインする**ので、**サインインの前に始めた認可要求の続き**を測れない。
        /// **戻り先へは進まない**（何が返るかを、呼び出し側で測るため）。
        /// </remarks>
        public async Task<string> SignInViaSignInPageAsync(AuthZResponse toSignIn)
        {
            if (toSignIn == null || !toSignIn.Redirected)
            {
                throw new InvalidOperationException(
                    "サインインの画面へのリダイレクトではありません: " + (toSignIn == null ? "null" : toSignIn.ToString()));
            }

            HttpResponseMessage get = await this.GetAsync(toSignIn.Location);
            string html = await get.Content.ReadAsStringAsync();

            Match m = AntiforgeryRegex.Match(html);
            if (!m.Success)
            {
                throw new InvalidOperationException(
                    "サインインの画面から __RequestVerificationToken を取得できませんでした（HTTP "
                    + (int)get.StatusCode + "）。");
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", m.Groups["value"].Value },
                { "Email", this.DefaultUserName ?? TestEnv.TestUserName(this.Target.Key) },
                { "Password", this.Config.Get("TestUserPWD") },
                { "RememberMe", "false" },
                { "ReturnUrl", Html.FieldValue(html, "ReturnUrl") },
                { "submitButtonName", "normal_signin" }
            };

            HttpResponseMessage post = await this.PostFormAsync("/Account/Login", form);

            // 成功時はリダイレクト。失敗時はログイン画面を再表示（HTTP 200）。
            if (post.Headers.Location == null)
            {
                throw new InvalidOperationException(
                    "サインインに失敗しました（HTTP " + (int)post.StatusCode
                    + "）。構成ファイルの利用者名とパスワードを確認してください。");
            }

            this.IsSignedIn = true;

            return post.Headers.Location.OriginalString;
        }

        #endregion

        #region 認可エンドポイント

        /// <summary>
        /// 認可リクエストを送る（リダイレクトは追跡しない）。
        /// </summary>
        /// <param name="parameters">クエリ パラメタ（値が null の項目は送らない）</param>
        /// <param name="path">エンドポイント（既定は /authorize）</param>
        /// <returns>AuthZResponse</returns>
        public async Task<AuthZResponse> AuthorizeAsync(
            IDictionary<string, string> parameters, string path = "/authorize")
        {
            HttpResponseMessage res = await this.GetAsync(path + "?" + BuildQuery(parameters));
            return await ToAuthZResponseAsync(res);
        }

        /// <summary>HttpResponseMessage を AuthZResponse に変換する</summary>
        /// <param name="res">応答</param>
        /// <returns>AuthZResponse</returns>
        public static async Task<AuthZResponse> ToAuthZResponseAsync(HttpResponseMessage res)
        {
            AuthZResponse result = new AuthZResponse();
            result.StatusCode = res.StatusCode;
            result.Parameters = new Dictionary<string, string>(StringComparer.Ordinal);
            result.RequestUrl = (res.RequestMessage == null || res.RequestMessage.RequestUri == null)
                ? null : res.RequestMessage.RequestUri.OriginalString;

            string location = (res.Headers.Location == null)
                ? null : res.Headers.Location.OriginalString;

            result.Location = location;

            if (string.IsNullOrEmpty(location))
            {
                result.Where = ParameterLocation.None;
                result.Body = await res.Content.ReadAsStringAsync();
                ResponseShape.CheckRedirect(res.RequestMessage == null ? null : res.RequestMessage.RequestUri, result);
                return result;
            }

            int hash = location.IndexOf('#');
            int question = location.IndexOf('?');

            // フラグメントが有れば、そちらを優先して見る（Implicit / Hybrid）。
            if (hash >= 0 && hash + 1 < location.Length)
            {
                result.Where = ParameterLocation.Fragment;
                ParseInto(location.Substring(hash + 1), result.Parameters);
                result.RedirectTo = location.Substring(0, (question >= 0 && question < hash) ? question : hash);
            }
            else if (question >= 0)
            {
                result.Where = ParameterLocation.Query;
                int end = (hash >= 0) ? hash : location.Length;
                ParseInto(location.Substring(question + 1, end - question - 1), result.Parameters);
                result.RedirectTo = location.Substring(0, question);
            }
            else
            {
                result.Where = ParameterLocation.None;
                result.RedirectTo = location;
            }

            // リダイレクトの規則を当てる（#469。307・token_type・error の文字）。
            ResponseShape.CheckRedirect(res.RequestMessage == null ? null : res.RequestMessage.RequestUri, result);

            return result;
        }

        /// <summary>
        /// 同意画面のフォームの送信先（絶対 URL。#359）
        /// </summary>
        /// <param name="authz">同意画面が返ってきた応答</param>
        /// <returns>送信先</returns>
        /// <remarks>
        /// **同意画面のフォームは、同意画面の送信の口（`<認可の口>/consent`。認可要求のクエリ付き）へ送る**（#359）。
        /// **以前は action が無く、認可要求と同じ URL へ送っていた**（その POST の口は、RP からの POST の認可要求に明け渡した）。
        /// **ブラウザと同じく、フォームの action を読んで送る。** action が無ければ、従来どおり要求の URL。
        /// </remarks>
        public static string ConsentFormUrl(AuthZResponse authz)
        {
            string action = Html.FormAttributeContaining(authz.Body, "submit.Grant", "action");

            return string.IsNullOrEmpty(action)
                ? authz.RequestUrl
                : new Uri(new Uri(authz.RequestUrl), action).AbsoluteUri;
        }

        /// <summary>
        /// 同意画面（OAuth2Authorize）で「許可」を押す。
        ///
        /// prompt=none を付けない認可リクエスト（Request Object 経由など）は、
        /// 一度この画面で止まる。**フォームは、同意画面の送信の口（action）へ POST する**（#359）。
        /// </summary>
        /// <param name="authz">同意画面が返ってきた応答</param>
        /// <returns>AuthZResponse</returns>
        public async Task<AuthZResponse> GrantConsentAsync(AuthZResponse authz)
        {
            if (!authz.NeedsConsent)
            {
                throw new InvalidOperationException(
                    "同意画面ではありません: " + authz.ToString());
            }

            Match m = AntiforgeryRegex.Match(authz.Body);

            if (!m.Success)
            {
                throw new InvalidOperationException(
                    "同意画面から __RequestVerificationToken を取得できませんでした。");
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", m.Groups["value"].Value },
                { "submit.Grant", "Grant" }
            };

            HttpResponseMessage res = await this.PostFormAsync(IdPClient.ConsentFormUrl(authz), form);
            return await ToAuthZResponseAsync(res);
        }

        /// <summary>画面を GET して本文を返す（#272 の段階 2）</summary>
        /// <param name="pathOrUrl">パスまたは URL</param>
        /// <returns>本文（失敗したら null）</returns>
        public async Task<string> GetStringAsync(string pathOrUrl)
        {
            HttpResponseMessage res = await this.GetAsync(pathOrUrl);

            return res.IsSuccessStatusCode
                ? await res.Content.ReadAsStringAsync() : null;
        }

        /// <summary>管理画面から同意を取り消す（#272 の段階 2）</summary>
        /// <param name="clientId">client_id</param>
        /// <returns>受け付けられたら true</returns>
        /// <remarks>
        /// **一覧画面から `__RequestVerificationToken` を取って POST する。**
        /// 画面を駆動するので、**ボタンが無ければ落ちる**（#257 と同じ考え方）。
        /// </remarks>
        public async Task<bool> RevokeConsentAsync(string clientId)
        {
            string html = await this.GetStringAsync("/Manage/ConsentGrants");

            if (string.IsNullOrEmpty(html))
            {
                return false;
            }

            Match m = IdPClient.AntiforgeryRegex.Match(html);

            if (!m.Success)
            {
                return false;
            }

            HttpResponseMessage res = await this.PostFormAsync("/Manage/RevokeConsent",
                new Dictionary<string, string>()
                {
                    { "__RequestVerificationToken", m.Groups["value"].Value },
                    { "clientId", clientId }
                });

            // **成功すれば一覧へリダイレクトする。**
            return res.IsSuccessStatusCode
                || res.StatusCode == System.Net.HttpStatusCode.Found
                || res.StatusCode == System.Net.HttpStatusCode.Redirect;
        }

        /// <summary>
        /// 同意画面（OAuth2Authorize）で「拒否」を押す（E-6 / #272 の段階 2）。
        ///
        /// prompt=none を付けない認可リクエスト（Request Object 経由など）は、
        /// 一度この画面で止まる。**フォームは、同意画面の送信の口（action）へ POST する**（#359）。
        /// </summary>
        /// <param name="authz">同意画面が返ってきた応答</param>
        /// <returns>AuthZResponse</returns>
        public async Task<AuthZResponse> DenyConsentAsync(AuthZResponse authz)
        {
            if (!authz.NeedsConsent)
            {
                throw new InvalidOperationException(
                    "同意画面ではありません: " + authz.ToString());
            }

            Match m = AntiforgeryRegex.Match(authz.Body);

            if (!m.Success)
            {
                throw new InvalidOperationException(
                    "同意画面から __RequestVerificationToken を取得できませんでした。");
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "__RequestVerificationToken", m.Groups["value"].Value },
                { "submit.Deny", "Deny" }
            };

            HttpResponseMessage res = await this.PostFormAsync(IdPClient.ConsentFormUrl(authz), form);
            return await ToAuthZResponseAsync(res);
        }

        /// <summary>
        /// 認可リクエストを送り、同意画面が出たら「許可」まで進める。
        /// </summary>
        /// <param name="url">認可リクエストのURL</param>
        /// <returns>AuthZResponse</returns>
        /// <summary>
        /// 認可リクエストを送り、同意画面が出たら「許可」まで進める（#272 の段階 2）。
        /// </summary>
        /// <param name="parameters">クエリ パラメタ</param>
        /// <param name="path">エンドポイント（既定は /authorize）</param>
        /// <returns>AuthZResponse</returns>
        /// <remarks>
        /// **同意を記録するようになった**ので（#272 の段階 2）、
        /// **初回の認可は同意画面を通る。**
        /// **2 回目以降は記録が在るので出ない**ので、この口で両方を扱える。
        /// </remarks>
        public async Task<AuthZResponse> AuthorizeAndGrantAsync(
            IDictionary<string, string> parameters, string path = "/authorize")
        {
            AuthZResponse authz = await this.AuthorizeAsync(parameters, path);

            if (authz.NeedsConsent)
            {
                authz = await this.GrantConsentAsync(authz);
            }

            return authz;
        }

        public async Task<AuthZResponse> AuthorizeAndGrantAsync(string url)
        {
            HttpResponseMessage res = await this.GetAsync(url);
            AuthZResponse authz = await ToAuthZResponseAsync(res);

            if (authz.NeedsConsent)
            {
                authz = await this.GrantConsentAsync(authz);
            }

            return authz;
        }

        #endregion

        #region トークン エンドポイントなど

        /// <summary>トークン エンドポイントを呼ぶ</summary>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> TokenAsync(IDictionary<string, string> form)
        {
            return this.PostJsonAsync("/token", form);
        }

        /// <summary>トークン エンドポイントを、DPoP の証明（EC の鍵）を添えて呼ぶ（#429）</summary>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **fapi2 の登録は、DPoP の鍵か証明書に縛れないトークン要求を断る**（FAPI 2.0 Security Profile §5.3.2.1 の 4。#429）。
        /// **縛ること自体を測るのではないテスト**が、fapi2 の登録でトークンを取るときに使う。
        /// **`htu` は Discovery が広告する `token_endpoint`**（ほかの DPoP のテストと同じ。RFC 9449 §4.2）。
        /// </remarks>
        public async Task<JsonResponse> TokenWithDPoPAsync(IDictionary<string, string> form)
        {
            JsonResponse discovery = await this.GetJsonAsync("/.well-known/openid-configuration");
            string tokenEndpoint = discovery.String("token_endpoint");

            string proof = JwsSigner.SignDPoP(this, new Dictionary<string, object>()
            {
                { "jti", Guid.NewGuid().ToString("N") },
                { "htm", "POST" },
                { "htu", tokenEndpoint },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() }
            });

            return await this.PostJsonAsync(this.ToLocalUrl(tokenEndpoint), form,
                new Dictionary<string, string>() { { "DPoP", proof } });
        }

        /// <summary>
        /// トークン エンドポイントを、client_secret_basic（Authorization ヘッダ）で呼ぶ。
        /// client_id / client_secret はフォームに入れない。
        /// </summary>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret（出力しないこと）</param>
        /// <param name="urlEncode">RFC 6749 §2.3.1 の符号化を行うか（既定 : 行う。#237）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> TokenWithBasicAuthAsync(
            IDictionary<string, string> form, string clientId, string clientSecret, bool urlEncode = true)
        {
            return this.PostJsonWithBasicAuthAsync("/token", form, clientId, clientSecret, urlEncode);
        }

        /// <summary>
        /// トークン エンドポイントを、クライアント証明書（mTLS）を添えて呼ぶ（#226）。
        /// </summary>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="certificate">クライアント証明書（null なら添えない）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **接続ごとに証明書が決まるので、この要求だけ別の HttpClient で送る。**
        /// サインインのクッキーは使わない（トークン エンドポイントはクライアント認証だけで動く）。
        /// サーバがクライアント証明書を受け付けるのは、test.ps1 -Launch が net10.0 版に
        /// テスト専用のフック（Tests/MtlsTestHook）を読ませたときだけ。
        /// </remarks>
        public Task<JsonResponse> TokenWithCertificateAsync(
            IDictionary<string, string> form, X509Certificate2 certificate)
        {
            return this.PostWithCertificateAsync("/token", form, certificate);
        }

        /// <summary>
        /// 任意の口へ、クライアント証明書（mTLS）を添えてフォームを POST する（#346）。
        /// </summary>
        /// <param name="path">パス（`/token`・`/device_authz` など）</param>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <param name="certificate">クライアント証明書（null なら添えない）</param>
        /// <param name="headers">足す要求ヘッダ（`DPoP` など。null なら足さない。#423）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>**`tls_client_auth` の device 登録は、`/device_authz` でも証明書で認証する**ので、トークンの口以外にも要る。</remarks>
        public async Task<JsonResponse> PostWithCertificateAsync(
            string path, IDictionary<string, string> form, X509Certificate2 certificate,
            IDictionary<string, string> headers = null)
        {
            using (HttpClientHandler handler = new HttpClientHandler())
            {
                handler.AllowAutoRedirect = false;
                handler.ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

                if (certificate != null)
                {
                    handler.ClientCertificateOptions = ClientCertificateOption.Manual;
                    handler.ClientCertificates.Add(certificate);
                }

                using (HttpClient http = new HttpClient(handler))
                {
                    http.Timeout = TimeSpan.FromSeconds(60);

                    Dictionary<string, string> body = new Dictionary<string, string>();
                    foreach (KeyValuePair<string, string> kv in form)
                    {
                        if (kv.Value != null)
                        {
                            body.Add(kv.Key, kv.Value);
                        }
                    }

                    using (HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, this.Absolute(path)))
                    {
                        req.Content = new FormUrlEncodedContent(body);

                        if (headers != null)
                        {
                            foreach (KeyValuePair<string, string> h in headers)
                            {
                                req.Headers.TryAddWithoutValidation(h.Key, h.Value);
                            }
                        }

                        HttpResponseMessage res = await http.SendAsync(req);

                        return await ToJsonResponseAsync(res);
                    }
                }
            }
        }

        /// <summary>
        /// UserInfo エンドポイントを、クライアント証明書（mTLS）を添えて呼ぶ
        /// </summary>
        /// <param name="accessToken">アクセス トークン</param>
        /// <param name="certificate">クライアント証明書（null なら添えない）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **証明書に紐づくトークン（cnf）が、その証明書の要求でだけ使えることを測るために要る**（RFC 8705 3）。
        /// 接続ごとに証明書が決まるので、この要求だけ別の HttpClient で送る。
        /// </remarks>
        public async Task<JsonResponse> UserInfoWithCertificateAsync(
            string accessToken, X509Certificate2 certificate)
        {
            using (HttpClientHandler handler = new HttpClientHandler())
            {
                handler.AllowAutoRedirect = false;
                handler.ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

                if (certificate != null)
                {
                    handler.ClientCertificateOptions = ClientCertificateOption.Manual;
                    handler.ClientCertificates.Add(certificate);
                }

                using (HttpClient http = new HttpClient(handler))
                {
                    http.Timeout = TimeSpan.FromSeconds(60);

                    HttpRequestMessage req = new HttpRequestMessage(
                        HttpMethod.Get, this.Absolute("/userinfo"));
                    req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + accessToken);

                    HttpResponseMessage res = await http.SendAsync(req);
                    return await ToJsonResponseAsync(res);
                }
            }
        }

        /// <summary>UserInfoエンドポイントを呼ぶ</summary>
        /// <param name="accessToken">アクセス トークン</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> UserInfoAsync(string accessToken)
        {
            return this.UserInfoWithAuthorizationAsync("Bearer " + accessToken);
        }

        /// <summary>
        /// UserInfoエンドポイントを、Authorization ヘッダを指定して呼ぶ。
        /// トークンが無い要求や、Bearer 以外の方式の要求を作るために使う（#196）。
        /// </summary>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> UserInfoWithAuthorizationAsync(string authorization)
        {
            return this.UserInfoWithHeadersAsync(authorization, null);
        }

        /// <summary>
        /// UserInfoエンドポイントを、Authorization ヘッダとほかの要求ヘッダを指定して呼ぶ（#384）。
        /// </summary>
        /// <param name="authorization">Authorization ヘッダの値（null なら付けない。出力しないこと）</param>
        /// <param name="headers">足す要求ヘッダ（例 `x-fapi-interaction-id`。null なら足さない）</param>
        /// <returns>JsonResponse（応答のヘッダは `Header(name)` で読む）</returns>
        public async Task<JsonResponse> UserInfoWithHeadersAsync(string authorization, IDictionary<string, string> headers)
        {
            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, this.Absolute("/userinfo"));

            if (authorization != null)
            {
                req.Headers.TryAddWithoutValidation("Authorization", authorization);
            }

            if (headers != null)
            {
                foreach (KeyValuePair<string, string> header in headers)
                {
                    req.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }

            HttpResponseMessage res = await this._http.SendAsync(req);
            return await ToJsonResponseAsync(res);
        }

        /// <summary>DPoP に縛られた access_token で、UserInfo エンドポイントを呼ぶ（任意のヘッダを足せる。#499）</summary>
        /// <param name="accessToken">access_token（`cnf.jkt` が、この IdPClient の DPoP の鍵のもの）</param>
        /// <param name="headers">足すヘッダ（無ければ null）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **`Authorization: DPoP …` と、同じ鍵で署名した証明（`ath` 付き）を送る**（RFC 9449 §7.1）。
        /// **`TokenWithDPoPAsync` で取ったトークンを、縛ること自体を測るのではないテストが使うとき**の口。
        /// **`htu` は Discovery が広告する `userinfo_endpoint`**（`TokenWithDPoPAsync` と同じ）。
        /// </remarks>
        public async Task<JsonResponse> UserInfoWithDPoPAsync(string accessToken, IDictionary<string, string> headers)
        {
            JsonResponse discovery = await this.GetJsonAsync("/.well-known/openid-configuration");
            string userInfoEndpoint = discovery.String("userinfo_endpoint");

            string ath;

            using (System.Security.Cryptography.SHA256 sha256 = System.Security.Cryptography.SHA256.Create())
            {
                ath = Base64Url.Encode(sha256.ComputeHash(Encoding.ASCII.GetBytes(accessToken)));
            }

            string proof = JwsSigner.SignDPoP(this, new Dictionary<string, object>()
            {
                { "jti", Guid.NewGuid().ToString("N") },
                { "htm", "GET" },
                { "htu", userInfoEndpoint },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                { "ath", ath }
            });

            HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, this.Absolute(this.ToLocalUrl(userInfoEndpoint)));

            req.Headers.TryAddWithoutValidation("Authorization", "DPoP " + accessToken);
            req.Headers.TryAddWithoutValidation("DPoP", proof);

            if (headers != null)
            {
                foreach (KeyValuePair<string, string> header in headers)
                {
                    req.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }

            HttpResponseMessage res = await this._http.SendAsync(req);
            return await ToJsonResponseAsync(res);
        }

        /// <summary>Introspectionエンドポイントを呼ぶ</summary>
        /// <param name="form">フォーム</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> IntrospectAsync(IDictionary<string, string> form)
        {
            return this.PostJsonAsync("/introspect", form);
        }

        /// <summary>Introspectionエンドポイントを、client_secret_basic（Authorization ヘッダ）で呼ぶ</summary>
        /// <param name="form">フォーム（client_id / client_secret は入れない）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> IntrospectWithBasicAuthAsync(
            IDictionary<string, string> form, string clientId, string clientSecret)
        {
            return this.PostJsonWithBasicAuthAsync("/introspect", form, clientId, clientSecret);
        }

        /// <summary>Revocationエンドポイントを呼ぶ</summary>
        /// <param name="form">フォーム</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> RevokeAsync(IDictionary<string, string> form)
        {
            return this.PostJsonAsync("/revoke", form);
        }

        /// <summary>Revocationエンドポイントを、client_secret_basic（Authorization ヘッダ）で呼ぶ</summary>
        /// <param name="form">フォーム（client_id / client_secret は入れない）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> RevokeWithBasicAuthAsync(
            IDictionary<string, string> form, string clientId, string clientSecret)
        {
            return this.PostJsonWithBasicAuthAsync("/revoke", form, clientId, clientSecret);
        }

        #endregion

        #region Device Authorization Grant（/device_authz・/device_verify）

        /// <summary>
        /// デバイス認可エンドポイント（/device_authz）を呼ぶ。
        /// RFC 8628 §3.1 で、**機器が**最初に行う要求に当たる（device_code と user_code を得る）。
        /// </summary>
        /// <param name="form">フォーム（値が null の項目は送らない）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> DeviceAuthorizationAsync(IDictionary<string, string> form)
        {
            return this.PostJsonAsync("/device_authz", form);
        }

        /// <summary>
        /// デバイス認可エンドポイント（/device_authz）を、client_secret_basic（Authorization ヘッダ）で呼ぶ。
        /// コンフィデンシャル クライアントの機器が使う（RFC 8628 3.1）。
        /// </summary>
        /// <param name="form">フォーム（client_id / client_secret は入れない）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret（出力しないこと）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> DeviceAuthorizationWithBasicAuthAsync(
            IDictionary<string, string> form, string clientId, string clientSecret)
        {
            return this.PostJsonWithBasicAuthAsync("/device_authz", form, clientId, clientSecret);
        }

        /// <summary>
        /// 検証画面（/device_verify）で user_code を入力し、許可または拒否を押す。
        /// RFC 8628 §3.3 で、ユーザが**機器とは別の端末で**行う操作に当たる。
        /// サインイン済みであること。
        /// </summary>
        /// <param name="userCode">user_code</param>
        /// <param name="allow">true : 許可 / false : 拒否</param>
        /// <returns>画面が受け付けたか（"Accepted." を表示したか）</returns>
        public async Task<bool> SubmitDeviceUserCodeAsync(string userCode, bool allow)
        {
            HttpResponseMessage get = await this.GetAsync("/device_verify");
            string html = await get.Content.ReadAsStringAsync();

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "user_code", userCode }
            };

            // 画面は AntiForgeryToken を埋めている。検証していなくても、画面どおりに送る。
            Match m = AntiforgeryRegex.Match(html);

            if (m.Success)
            {
                form.Add("__RequestVerificationToken", m.Groups["value"].Value);
            }

            // どちらのボタンを押したかは、ボタンの name が送られるかで判別される。
            if (allow)
            {
                form.Add("allow", "Allow");
            }
            else
            {
                form.Add("deny", "Deny");
            }

            HttpResponseMessage post = await this.PostFormAsync("/device_verify", form);
            string body = await post.Content.ReadAsStringAsync();

            return post.StatusCode == HttpStatusCode.OK && body.Contains("Accepted.");
        }

        #endregion

        #region 非構造化データ（/Manage/AddUnstructuredData）

        /// <summary>
        /// 非構造化データ（UnstructuredData）を、画面から設定する（#230）。
        /// </summary>
        /// <param name="data1">usd1 に入る値</param>
        /// <param name="data2">usd2 に入る値</param>
        /// <returns>保存できたか</returns>
        /// <remarks>
        /// **`profile` / `address` のクレームの値は、ここに入る**（`UserClaimsMapping` が指す先）。
        /// 画面は ViewModel を丸ごと JSON にして保存するので、**usd1 / usd2 しか入れられない。**
        /// テストは、この 2 つを値の在り処として使う。
        ///
        /// `CanEditUnstructuredData` と `EnableEditingOfUserAttribute` が有効であること
        /// （雛形の既定は両方 true）。サインイン済みである必要がある。
        /// </remarks>
        public async Task<bool> SetUnstructuredDataAsync(string data1, string data2)
        {
            HttpResponseMessage get = await this.GetAsync("/Manage/AddUnstructuredData");
            string html = await get.Content.ReadAsStringAsync();

            if (get.StatusCode != HttpStatusCode.OK)
            {
                return false;
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "UnstructuredData1", data1 ?? "" },
                { "UnstructuredData2", data2 ?? "" }
            };

            Match m = AntiforgeryRegex.Match(html);

            if (m.Success)
            {
                form.Add("__RequestVerificationToken", m.Groups["value"].Value);
            }

            HttpResponseMessage post = await this.PostFormAsync("/Manage/AddUnstructuredData", form);

            // 成功すると、管理画面へリダイレクトする。
            return post.StatusCode == HttpStatusCode.Found
                || post.StatusCode == HttpStatusCode.Redirect;
        }

        #endregion

        #region CIBA（/ciba_authz）

        /// <summary>
        /// CIBA の認証リクエストを送る（POST /ciba_authz）。
        /// 要求そのものは、事前に /ros（PAR）へ登録した Request Object を request_uri で指す。
        /// </summary>
        /// <param name="form">フォーム（request_uri）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> CibaAuthorizeAsync(IDictionary<string, string> form)
        {
            return this.PostJsonAsync("/ciba_authz", form);
        }

        /// <summary>
        /// CIBA の認証リクエストを、client_secret_basic で送る（POST /ciba_authz）。
        /// </summary>
        /// <param name="form">フォーム（request または request_uri）</param>
        /// <param name="clientId">client_id</param>
        /// <param name="clientSecret">client_secret</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **CIBA Core §7.1 は、この口でのクライアント認証を MUST としている**（#234 の段階 3）。
        /// 認証を付けない <see cref="CibaAuthorizeAsync(IDictionary{string, string})"/> は、
        /// **断られることを確かめる**ために残してある。
        /// </remarks>
        public Task<JsonResponse> CibaAuthorizeWithBasicAuthAsync(
            IDictionary<string, string> form, string clientId, string clientSecret)
        {
            return this.PostJsonWithBasicAuthAsync("/ciba_authz", form, clientId, clientSecret);
        }

        /// <summary>
        /// CIBA の認証リクエストを、client_assertion（private_key_jwt）で送る（POST /ciba_authz）。
        /// </summary>
        /// <param name="form">フォーム（request または request_uri）</param>
        /// <param name="clientId">client_id（アサーションの iss・sub）</param>
        /// <param name="alg">`ES256`（既定。EC の鍵）・`PS256`（RSA の鍵）</param>
        /// <returns>JsonResponse</returns>
        /// <remarks>
        /// **fapi_ciba の登録は、クライアント認証を MTLS か private_key_jwt に限る**（FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14。#501）。
        /// 秘密で送る <see cref="CibaAuthorizeWithBasicAuthAsync"/> は、**断られることを確かめる**ために残してある。
        /// </remarks>
        public Task<JsonResponse> CibaAuthorizeWithClientAssertionAsync(
            IDictionary<string, string> form, string clientId, string alg = "ES256")
        {
            Dictionary<string, string> withAssertion = new Dictionary<string, string>(form)
            {
                { "client_assertion_type", IdPClient.JwtBearerClientAssertionType },
                { "client_assertion", this.ClientAssertion(clientId, alg) }
            };

            return this.PostJsonAsync("/ciba_authz", withAssertion);
        }

        /// <summary>client_assertion_type（RFC 7523 §2.2）</summary>
        public const string JwtBearerClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

        /// <summary>
        /// client_assertion を作る（`aud` は issuer。`jti` は呼ぶたびに作る）。
        /// </summary>
        /// <param name="clientId">client_id（iss・sub）</param>
        /// <param name="alg">`ES256`（既定。EC の鍵）・`PS256`（RSA の鍵）。FAPI の登録は RS256 を断る（#395）</param>
        /// <returns>client_assertion</returns>
        /// <remarks>
        /// **`aud` は issuer**（RFC 10070 §4。CIBA の口も issuer を受ける。CIBA Core 1.0 §7.1）。
        /// </remarks>
        public string ClientAssertion(string clientId, string alg = "ES256")
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

            Dictionary<string, object> payload = new Dictionary<string, object>()
            {
                { "iss", clientId },
                { "sub", clientId },
                { "aud", this.Issuer() },
                { "jti", Guid.NewGuid().ToString("N") },
                { "iat", now },
                { "exp", now + 300 }
            };

            return alg == "PS256" ? JwsSigner.SignPS256(this, payload) : JwsSigner.SignES256(this, payload);
        }

        #endregion

        #region 認証デバイスの代わり（/SetDeviceToken・/ciba_result）

        /// <summary>
        /// 認証デバイスを登録する（POST /SetDeviceToken）。
        /// 認証デバイス（authentication_device）が、サインインの後に送る要求と同じ形（Bearer ＋ device_token）。
        /// </summary>
        /// <param name="accessToken">ユーザのアクセス トークン（null なら Authorization ヘッダを付けない）</param>
        /// <param name="deviceToken">デバイス・トークン（プッシュ通知の宛先。null なら送らない）</param>
        /// <returns>JsonResponse（本文は "OK" / "NG"）</returns>
        public Task<JsonResponse> SetDeviceTokenAsync(string accessToken, string deviceToken)
        {
            return this.PostJsonWithAuthorizationAsync("/SetDeviceToken",
                new Dictionary<string, string>() { { "device_token", deviceToken } },
                accessToken == null ? null : "Bearer " + accessToken);
        }

        /// <summary>
        /// CIBA の要求への返答を送る（POST /ciba_result）。
        /// 認証デバイスが、プッシュ通知を受けて「許可 / 拒否」を押したときに送る要求と同じ形。
        /// </summary>
        /// <param name="accessToken">ユーザのアクセス トークン（null なら Authorization ヘッダを付けない）</param>
        /// <param name="authReqId">auth_req_id（プッシュ通知の data にある。null なら送らない）</param>
        /// <param name="result">"true"（許可）/ "false"（拒否）。不正な値を送るテストのため、文字列で受ける</param>
        /// <returns>JsonResponse（本文は "OK" / "NG"）</returns>
        public Task<JsonResponse> CibaPushResultAsync(string accessToken, string authReqId, string result)
        {
            return this.PostJsonWithAuthorizationAsync("/ciba_result",
                new Dictionary<string, string>() { { "auth_req_id", authReqId }, { "result", result } },
                accessToken == null ? null : "Bearer " + accessToken);
        }

        /// <summary>
        /// 2FA のプッシュ承認を送る（POST /2fa_result）。
        /// 認証デバイスが、プッシュ通知で受け取ったコードを送り返すときと同じ形（#213）。
        /// </summary>
        /// <param name="accessToken">ユーザのアクセス トークン（null なら Authorization ヘッダを付けない）</param>
        /// <param name="code">2FA のコード（プッシュ通知の data にある。null なら送らない）</param>
        /// <returns>JsonResponse（本文は "OK" / "NG"）</returns>
        public Task<JsonResponse> TwoFactorPushResultAsync(string accessToken, string code)
        {
            return this.TwoFactorPushResultAsync(accessToken, code, null);
        }

        /// <summary>/2fa_result に、サインインの試みの値（attempt）も添えて承認を送る（#560）</summary>
        /// <param name="accessToken">認証デバイスのクライアントの access_token</param>
        /// <param name="code">2FA のコード</param>
        /// <param name="attempt">プッシュの data の attempt（null なら送らない）</param>
        /// <returns>JsonResponse</returns>
        public Task<JsonResponse> TwoFactorPushResultAsync(string accessToken, string code, string attempt)
        {
            Dictionary<string, string> form = new Dictionary<string, string>() { { "code", code } };

            if (attempt != null)
            {
                form["attempt"] = attempt;
            }

            return this.PostJsonWithAuthorizationAsync("/2fa_result", form,
                accessToken == null ? null : "Bearer " + accessToken);
        }

        #endregion

        #region RP-Initiated Logout（/end_session。#232）

        /// <summary>ログアウト要求のパラメタを組み立てる（値が null の項目は送らない）</summary>
        /// <param name="idTokenHint">id_token_hint</param>
        /// <param name="clientId">client_id</param>
        /// <param name="postLogoutRedirectUri">post_logout_redirect_uri</param>
        /// <param name="state">state</param>
        /// <returns>パラメタ</returns>
        private static Dictionary<string, string> EndSessionParams(
            string idTokenHint, string clientId, string postLogoutRedirectUri, string state)
        {
            return new Dictionary<string, string>()
            {
                { "id_token_hint", idTokenHint },
                { "client_id", clientId },
                { "post_logout_redirect_uri", postLogoutRedirectUri },
                { "state", state }
            };
        }

        /// <summary>
        /// ログアウト エンドポイント（/end_session）を GET で呼ぶ（#232）。
        /// </summary>
        /// <param name="idTokenHint">id_token_hint（null なら送らない）</param>
        /// <param name="clientId">client_id（null なら送らない）</param>
        /// <param name="postLogoutRedirectUri">post_logout_redirect_uri（null なら送らない）</param>
        /// <param name="state">state（null なら送らない）</param>
        /// <returns>応答（リダイレクトは自動追跡しないので、Location を観測できる）</returns>
        public async Task<HttpResponseMessage> EndSessionAsync(
            string idTokenHint = null, string clientId = null,
            string postLogoutRedirectUri = null, string state = null)
        {
            string query = BuildQuery(
                EndSessionParams(idTokenHint, clientId, postLogoutRedirectUri, state));

            HttpResponseMessage res = await this.GetAsync("/end_session?" + query);

            this.NoteSignedOut(res);

            return res;
        }

        /// <summary>
        /// ログアウト エンドポイント（/end_session）を POST で呼ぶ（#232）。
        /// </summary>
        /// <param name="idTokenHint">id_token_hint（null なら送らない）</param>
        /// <param name="clientId">client_id（null なら送らない）</param>
        /// <param name="postLogoutRedirectUri">post_logout_redirect_uri（null なら送らない）</param>
        /// <param name="state">state（null なら送らない）</param>
        /// <returns>応答</returns>
        /// <remarks>**GET と POST の両方を受けることが MUST**（RP-Initiated Logout 1.0 §2）。</remarks>
        public async Task<HttpResponseMessage> EndSessionPostAsync(
            string idTokenHint = null, string clientId = null,
            string postLogoutRedirectUri = null, string state = null)
        {
            HttpResponseMessage res = await this.PostFormAsync("/end_session",
                EndSessionParams(idTokenHint, clientId, postLogoutRedirectUri, state));

            this.NoteSignedOut(res);

            return res;
        }

        /// <summary>
        /// 画面に埋まっているログアウト要求の hidden を取り出す（#232）。
        /// </summary>
        /// <param name="html">画面の HTML</param>
        /// <returns>フォームの項目</returns>
        private static Dictionary<string, string> LogoutHiddenValues(string html)
        {
            Dictionary<string, string> form = new Dictionary<string, string>();

            foreach (string name in new string[] {
                "id_token_hint", "client_id", "post_logout_redirect_uri", "state" })
            {
                Match hidden = new Regex(
                    "name=\"" + name + "\"[^>]*value=\"(?<value>[^\"]*)\"",
                    RegexOptions.IgnoreCase).Match(html);

                if (hidden.Success)
                {
                    form.Add(name, hidden.Groups["value"].Value);
                }
            }

            return form;
        }

        /// <summary>
        /// 自己テストの画面が出している「Sign out」のフォームを、そのまま送る（#232）。
        /// </summary>
        /// <param name="html">認可コード フローの結果画面（OAuth2AuthorizationCodeGrantClient）の HTML</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **画面と同じものを送る**（`id_token_hint` ＋ `post_logout_redirect_uri` ＋ `state`）。
        /// RP からの要求なので、**AntiForgeryToken は送らない**（/end_session は検証しない）。
        /// </remarks>
        public async Task<HttpResponseMessage> SubmitSelfTestLogoutAsync(string html)
        {
            HttpResponseMessage res = await this.PostFormAsync(
                "/end_session", LogoutHiddenValues(html));

            this.NoteSignedOut(res);

            return res;
        }

        /// <summary>
        /// 確認画面（EndSession）に「はい」または「いいえ」を返す（#232）。
        /// </summary>
        /// <param name="html">確認画面の HTML</param>
        /// <param name="allow">true : はい / false : いいえ</param>
        /// <returns>応答</returns>
        /// <remarks>
        /// **画面が出している hidden の値を、そのまま送り返す**（要求のパラメタは、確認の後に再検証される）。
        /// 画面は AntiForgeryToken を埋めており、**こちらは検証される**ので必ず送る。
        /// </remarks>
        public async Task<HttpResponseMessage> ConfirmEndSessionAsync(string html, bool allow)
        {
            Dictionary<string, string> form = LogoutHiddenValues(html);

            Match token = AntiforgeryRegex.Match(html);

            if (token.Success)
            {
                form.Add("__RequestVerificationToken", token.Groups["value"].Value);
            }

            // どちらのボタンを押したかは、ボタンの name が送られるかで判別される。
            form.Add(allow ? "allow" : "deny", allow ? "Yes" : "No");

            HttpResponseMessage res = await this.PostFormAsync("/Account/EndSessionConfirm", form);

            this.NoteSignedOut(res);

            return res;
        }

        /// <summary>
        /// サーバ側のセッションが残っているか（#232）。
        /// </summary>
        /// <returns>残っていれば true</returns>
        /// <remarks>
        /// **サインインが要る画面**（/Manage/Index）が開けるかで見る。
        /// サインアウトしていれば、サインイン画面へのリダイレクト（302）になる。
        /// </remarks>
        public async Task<bool> IsSessionAliveAsync()
        {
            HttpResponseMessage res = await this.GetAsync("/Manage/Index");

            return res.StatusCode == HttpStatusCode.OK;
        }

        /// <summary>
        /// 画面からサインアウトする（POST /Account/Logout。#568）。
        /// </summary>
        /// <returns>POST の応答</returns>
        /// <remarks>
        /// **`/Account/Logout` は、偽造防止のトークン付きの POST だけでサインアウトする**（GET は確認の画面。OWASP ASVS 5.0.0 3.5.3）。
        /// **確認の画面（GET）からトークンを取り、POST する。** サインインしていなければ、確認の画面は出ずにトークンを取れないので、例外にする。
        /// </remarks>
        public async Task<HttpResponseMessage> SignOutAsync()
        {
            HttpResponseMessage get = await this.GetAsync("/Account/Logout");
            string html = await get.Content.ReadAsStringAsync();

            Match m = AntiforgeryRegex.Match(html);
            if (!m.Success)
            {
                throw new InvalidOperationException(
                    "サインアウトの確認の画面から __RequestVerificationToken を取得できませんでした（HTTP "
                    + (int)get.StatusCode + "。サインインしていない？）。");
            }

            HttpResponseMessage res = await this.PostFormAsync("/Account/Logout",
                new Dictionary<string, string>() { { "__RequestVerificationToken", m.Groups["value"].Value } });

            this.IsSignedIn = false;

            return res;
        }

        /// <summary>ログアウトが行われた（リダイレクトで返った）ら、サインイン済みの印を降ろす</summary>
        /// <param name="res">/end_session の応答</param>
        /// <remarks>
        /// **確認画面（200）のときは降ろさない。** その場合、セッションはまだ生きている。
        /// </remarks>
        private void NoteSignedOut(HttpResponseMessage res)
        {
            if (res.StatusCode == HttpStatusCode.Found
                || res.StatusCode == HttpStatusCode.Redirect
                || res.StatusCode == HttpStatusCode.SeeOther)
            {
                this.IsSignedIn = false;
            }
        }

        #endregion

        #region 自己テスト（/Home/Saml2OAuth2Starters）

        /// <summary>
        /// 自己テストの Device AuthZ 画面から「Start polling.」を押す（#246）。
        /// </summary>
        /// <param name="html">DeviceAuthZResponse 画面の HTML</param>
        /// <returns>応答（ポーリングの結果の画面）</returns>
        /// <remarks>
        /// **画面が出している hidden（client_id・device_code・interval）を、そのまま送り返す。**
        /// 画面は AntiForgeryToken を埋めているので、それも送る。
        /// </remarks>
        public async Task<HttpResponseMessage> SubmitDeviceAuthZPollingAsync(string html)
        {
            Dictionary<string, string> form = new Dictionary<string, string>();

            foreach (string name in new string[] { "client_id", "device_code", "interval" })
            {
                Match hidden = new Regex(
                    "name=\"" + name + "\"[^>]*value=\"(?<value>[^\"]*)\"",
                    RegexOptions.IgnoreCase).Match(html);

                if (hidden.Success)
                {
                    form.Add(name, hidden.Groups["value"].Value);
                }
            }

            Match token = AntiforgeryRegex.Match(html);

            if (token.Success)
            {
                form.Add("__RequestVerificationToken", token.Groups["value"].Value);
            }

            return await this.PostFormAsync("/Home/DeviceAuthZResponse", form);
        }

        /// <summary>
        /// アプリに同梱の自己テスト（OAuth2Starters）を起動する。
        ///
        /// 24 通りのフローが submit.&lt;名前&gt; 1 つで起動できるので、
        /// FAPI2 の Request Object のように組み立てが複雑なフローは、これで駆動する。
        /// </summary>
        /// <param name="submitButton">submit. を除いたボタン名（AuthorizationCodeFAPI2_PAR など）</param>
        /// <param name="clientType">normal / fapi1 / fapi2 / device / fapi_ciba（空はログイン ユーザ）</param>
        /// <param name="clarifyRedirectUri">認可リクエストに redirect_uri を明示するか</param>
        /// <param name="responseMode">response_mode（既定は空）</param>
        /// <param name="prompt">prompt（null なら送らない。#246 の項目 3）</param>
        /// <param name="maxAge">max_age（null なら送らない。#246 の項目 3）</param>
        /// <returns>応答（リダイレクトは追跡しない）</returns>
        public async Task<HttpResponseMessage> StartSelfTestAsync(
            string submitButton, string clientType = "normal",
            bool clarifyRedirectUri = true, string responseMode = "",
            string prompt = null, string maxAge = null)
        {
            HttpResponseMessage get = await this.GetAsync("/Home/Saml2OAuth2Starters");
            string html = await get.Content.ReadAsStringAsync();

            Match m = AntiforgeryRegex.Match(html);

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "ClientType", clientType },
                { "ClarifyRedirectUri", clarifyRedirectUri ? "true" : "false" },
                { "ResponseMode", responseMode },
                { "submit." + submitButton, submitButton }
            };

            // **画面の選択（prompt / max_age）を、そのまま送る**（#246 の項目 3）。
            //   null なら送らない（「送らない」と「空で送る」を区別するため）。
            if (prompt != null)
            {
                form.Add("Prompt", prompt);
            }

            if (maxAge != null)
            {
                form.Add("MaxAge", maxAge);
            }

            if (m.Success)
            {
                form.Add("__RequestVerificationToken", m.Groups["value"].Value);
            }

            return await this.PostFormAsync("/Home/Saml2OAuth2Starters", form);
        }

        /// <summary>
        /// 自己テストの FAPI2 の PAR のボタン（`AuthorizationCodeFAPI2_PAR`）を押し、預けた結果の画面から、認可へ進む URL を取り出す（#497）。
        /// </summary>
        /// <returns>認可エンドポイントの URL（待ち受けている URL に直したもの。預けられなければ null）</returns>
        /// <remarks>
        /// **fapi2 の登録は、PAR を使わない認可要求を断る**（FAPI 2.0 Security Profile §5.3.2.2 の 2・3。#497）。
        /// **以前の `/ros` に預けるボタン（`AuthorizationCodeFAPI2`）は消した**ので、fapi2 の自己テストはこれで駆動する。
        /// **PAR のボタンは、直接リダイレクトせず、預けた結果の画面を返す**（request_uri を目視で確かめるため。#246）。
        /// </remarks>
        public async Task<string> StartFapi2ParSelfTestAsync()
        {
            HttpResponseMessage posted = await this.StartSelfTestAsync("AuthorizationCodeFAPI2_PAR", "fapi2");
            string html = await posted.Content.ReadAsStringAsync();

            Match link = Regex.Match(html, "href=\"(?<url>[^\"]*request_uri=[^\"]*)\"");

            return link.Success ? this.ToLocalUrl(WebUtility.HtmlDecode(link.Groups["url"].Value)) : null;
        }

        #endregion

        #region クエリ文字列

        /// <summary>
        /// クエリ文字列を組み立てる。
        /// 値が null の項目は出力しない（空文字列は "key=" として出力する）。
        /// </summary>
        /// <param name="parameters">パラメタ</param>
        /// <returns>クエリ文字列</returns>
        public static string BuildQuery(IDictionary<string, string> parameters)
        {
            StringBuilder sb = new StringBuilder();

            foreach (KeyValuePair<string, string> p in parameters)
            {
                if (p.Value == null)
                {
                    continue;
                }

                if (sb.Length > 0)
                {
                    sb.Append('&');
                }

                sb.Append(Uri.EscapeDataString(p.Key));
                sb.Append('=');
                sb.Append(Uri.EscapeDataString(p.Value));
            }

            return sb.ToString();
        }

        /// <summary>クエリ文字列を辞書に取り込む</summary>
        /// <param name="query">? や # を除いたクエリ文字列</param>
        /// <param name="into">格納先</param>
        public static void ParseInto(string query, IDictionary<string, string> into)
        {
            foreach (string pair in query.Split('&'))
            {
                if (pair.Length == 0)
                {
                    continue;
                }

                int eq = pair.IndexOf('=');

                if (eq < 0)
                {
                    into[Uri.UnescapeDataString(pair)] = "";
                }
                else
                {
                    into[Uri.UnescapeDataString(pair.Substring(0, eq))] =
                        Uri.UnescapeDataString(pair.Substring(eq + 1).Replace("+", "%20"));
                }
            }
        }

        #endregion

        #region WebAuthn（#137）

        //  **認証器が無いので、測れるのはサーバ側だけである。**
        //    **`navigator.credentials` を呼ぶのはブラウザ**なので、
        //    **attestation / assertion を作るには仮想認証器（CDP）が要る。**
        //    **この基盤は HttpClient だけなので、そこまでは測らない。**
        //
        //    **測れるのは、「要求を組み立てる段」と「壊れた入力の扱い」**である。

        /// <summary>WebAuthn の登録画面を開いて、段階 0（options）まで進める（#137）</summary>
        /// <param name="userName">登録する利用者名</param>
        /// <param name="residentKey">レジデント・キーを要求するか</param>
        /// <param name="authenticatorAttachment">platform / cross-platform / 空</param>
        /// <param name="userVerification">required / preferred / discouraged</param>
        /// <param name="attestation">none / indirect / direct</param>
        /// <param name="password">今のパスワード（段階 0 で確かめる。#294。null ならテスト利用者のパスワード）</param>
        /// <returns>応答の HTML（画面が無ければ null）</returns>
        public async Task<string> WebAuthnCreationOptionsAsync(
            string userName, bool residentKey = false,
            string authenticatorAttachment = "", string userVerification = "preferred",
            string attestation = "none", string password = null)
        {
            HttpResponseMessage get = await this.GetAsync("/Manage/AddWebAuthnData");

            if (get.StatusCode != HttpStatusCode.OK)
            {
                return null;
            }

            string html = await get.Content.ReadAsStringAsync();

            string fido2Data =
                "{\"username\":\"" + userName + "\""
                + ",\"displayName\":\"" + userName + "\""
                + ",\"authenticatorSelection\":{"
                + "\"residentKey\":" + (residentKey ? "true" : "false")
                + ",\"authenticatorAttachment\":\"" + authenticatorAttachment + "\""
                + ",\"userVerification\":\"" + userVerification + "\"}"
                + ",\"attestation\":\"" + attestation + "\"}";

            return await this.PostWebAuthnRegisterAsync(html, "0", fido2Data,
                password ?? this.Config.Get("TestUserPWD"));
        }

        /// <summary>WebAuthn の登録画面へ、段階 1（attestation）を送る（#137）</summary>
        /// <param name="htmlOfStep0">段階 0 の応答の HTML（トークンを取る）</param>
        /// <param name="attestationJson">attestation の JSON</param>
        /// <returns>応答の HTML</returns>
        public Task<string> WebAuthnAttestationAsync(string htmlOfStep0, string attestationJson)
        {
            return this.PostWebAuthnRegisterAsync(htmlOfStep0, "1", attestationJson);
        }

        /// <summary>登録画面への POST（段階番号を指定する）</summary>
        /// <param name="html">トークンを含む HTML</param>
        /// <param name="sequenceNo">段階番号</param>
        /// <param name="fido2Data">送る JSON</param>
        /// <param name="password">今のパスワード（段階 0 だけ送る。#294）</param>
        /// <returns>応答の HTML</returns>
        private async Task<string> PostWebAuthnRegisterAsync(
            string html, string sequenceNo, string fido2Data, string password = null)
        {
            if (string.IsNullOrEmpty(html))
            {
                return null;
            }

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "sequenceNo", sequenceNo },
                { "fido2Data", fido2Data }
            };

            if (password != null)
            {
                form.Add("password", password);
            }

            Match m = AntiforgeryRegex.Match(html);

            if (m.Success)
            {
                form.Add("__RequestVerificationToken", m.Groups["value"].Value);
            }

            HttpResponseMessage post =
                await this.PostFormAsync("/Manage/AddWebAuthnData", form);

            return await post.Content.ReadAsStringAsync();
        }

        /// <summary>WebAuthn のサインインの段階 0（options）まで進める（#137）</summary>
        /// <param name="userName">利用者名</param>
        /// <param name="userVerification">required / preferred / discouraged</param>
        /// <returns>応答の HTML（画面が無ければ null）</returns>
        public async Task<string> WebAuthnAssertionOptionsAsync(
            string userName, string userVerification = "preferred")
        {
            HttpResponseMessage get = await this.GetAsync("/Account/Login");

            if (get.StatusCode != HttpStatusCode.OK)
            {
                return null;
            }

            string html = await get.Content.ReadAsStringAsync();

            string fido2Data =
                "{\"username\":\"" + userName + "\""
                + ",\"userVerification\":\"" + userVerification + "\"}";

            Dictionary<string, string> form = new Dictionary<string, string>()
            {
                { "Email", userName },
                { "Password", "" },
                { "SequenceNo", "0" },
                { "Fido2Data", fido2Data },
                { "submitButtonName", "webauthn_signin" }
            };

            Match m = AntiforgeryRegex.Match(html);

            if (m.Success)
            {
                form.Add("__RequestVerificationToken", m.Groups["value"].Value);
            }

            HttpResponseMessage post = await this.PostFormAsync("/Account/Login", form);

            return await post.Content.ReadAsStringAsync();
        }

        #endregion
    }
}
