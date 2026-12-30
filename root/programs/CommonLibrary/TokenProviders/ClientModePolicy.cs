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
//* クラス名        ：ClientModePolicy
//* クラス日本語名  ：登録種別ごとに、どの経路を許すか（表）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/22  玄人 幸道         新規（#224 の段階 1 : permittedLevel の大小比較を、表に置き換える）
//*  2026/09/25  玄人 幸道         認可コード × private_key_jwt に fapi2 を足した（#238）
//*  2026/09/26  玄人 幸道         refresh_token を、非対称の証明なら fapi1 / fapi2 にも開いた（#239 の段階 3）
//*  2026/11/08  玄人 幸道         mTLS の行のコメント「net10.0 のみ」を、E2E の測り方の話だと分かる書き方にした（行は両版で効く。#345）
//*  2026/11/09  玄人 幸道         認可コード × private_key_jwt の行から device を外した（#346。#224 で水準の比較から移しただけの行で、意図が無かった）
//*  2026/11/24  玄人 幸道         client_credentials を、非対称の証明（private_key_jwt・mTLS）なら fapi2 にも開いた（#424）
//*  2026/11/24  玄人 幸道         client_credentials の行のコメントを、fapi2 は送信者の拘束を項目によらず強制する形に直した（#429）
//*  2026/12/08  玄人 幸道         認可コード × PKCE だけの行から fapi1 を外した（FAPI 1.0 Advanced §5.2.2 の 14・16。#500）
//*  2026/12/08  玄人 幸道         CIBA の行を private_key_jwt・mTLS に限った（FAPI-CIBA §5.2.2。#501）
//*  2026/12/09  玄人 幸道         どれかの経路でその証明を許すかの判定（IsAllowedOnAnyFlow）を足した（/revoke・/introspect が使う。#504）
//*  2026/12/30  玄人 幸道         refresh_token の経路を device の登録にも開いた（RFC 8628 §3.5。#634）
//**********************************************************************************

using MultiPurposeAuthSite.Util.Sts;

using System;
using System.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.FastReflection;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// 登録種別（client_mode）ごとに、どの経路を許すか（#224）
    /// </summary>
    /// <remarks>
    /// **「経路 × 何を証明したか」から、通す登録種別を表で引く。**
    ///
    /// 以前は「この経路が認める水準（permittedLevel）」を数値で持ち、
    /// 「登録種別 &lt;= 水準」で判定していた。しかし
    /// ・device / fapi_ciba は水準ではなく種別で、fapi2 より上では「一致」に切り替えていた
    /// ・device を通すための例外がハードコードされていた
    /// ・経路の可否（refresh / ROPC などは normal だけ）まで、水準の数値で表していた
    /// ため、**1 本の順序では表せなくなっていた。**
    ///
    /// **段階 1 では、判定の結果を 1 つも変えていない。** 以前の判定を、そのまま表に展開したもの。
    /// 振る舞いを変えるときは、この表の行を書き換える（#224 の段階 2）。
    ///
    /// **表は、トークンを出す時点（証明が分かった後）の判定に使う。** それより前の段階
    /// （認可エンドポイント、/ciba_authz、refresh_token を渡すかどうか）では、
    /// 証明がまだ分からないので MayUse（その経路を、何かの証明で使えるか）で見る。
    /// </remarks>
    public static class ClientModePolicy
    {
        #region 経路と証明

        /// <summary>経路（グラント / 認可エンドポイントの応答の種類）</summary>
        public enum Flow
        {
            /// <summary>Implicit（認可エンドポイント）</summary>
            Implicit,
            /// <summary>Hybrid（認可エンドポイント）</summary>
            Hybrid,
            /// <summary>認可コード（トークン エンドポイント）</summary>
            AuthorizationCode,
            /// <summary>refresh_token</summary>
            RefreshToken,
            /// <summary>ROPC（password）</summary>
            ResourceOwnerPassword,
            /// <summary>client_credentials</summary>
            ClientCredentials,
            /// <summary>JWT Bearer（RFC 7523 の認可グラント）</summary>
            JwtBearer,
            /// <summary>CIBA</summary>
            Ciba,
            /// <summary>Device AuthZ</summary>
            DeviceAuthZ
        }

        /// <summary>クライアントが、その要求で何を証明したか</summary>
        public enum Proof
        {
            /// <summary>表の中だけで使う : 証明を問わない</summary>
            Any,
            /// <summary>証明なし（認可エンドポイント など）</summary>
            None,
            /// <summary>client_secret</summary>
            ClientSecret,
            /// <summary>client_secret と PKCE の併用（#220）</summary>
            ClientSecretAndPkce,
            /// <summary>PKCE の S256（client_secret なし）</summary>
            PkceS256,
            /// <summary>PKCE の plain（client_secret なし）</summary>
            PkcePlain,
            /// <summary>private_key_jwt（クライアント アサーション）</summary>
            PrivateKeyJwt,
            /// <summary>mTLS（クライアント証明書）</summary>
            Mtls
        }

        #endregion

        #region 表

        /// <summary>表の 1 行</summary>
        private sealed class Rule
        {
            /// <summary>経路</summary>
            public Flow Flow { get; }

            /// <summary>証明（Any なら問わない）</summary>
            public Proof Proof { get; }

            /// <summary>通す登録種別</summary>
            public OAuth2AndOIDCEnum.ClientMode[] Allowed { get; }

            /// <summary>constructor</summary>
            /// <param name="flow">経路</param>
            /// <param name="proof">証明</param>
            /// <param name="allowed">通す登録種別</param>
            public Rule(Flow flow, Proof proof, params OAuth2AndOIDCEnum.ClientMode[] allowed)
            {
                this.Flow = flow;
                this.Proof = proof;
                this.Allowed = allowed;
            }
        }

        private const OAuth2AndOIDCEnum.ClientMode Normal = OAuth2AndOIDCEnum.ClientMode.normal;
        private const OAuth2AndOIDCEnum.ClientMode Fapi1 = OAuth2AndOIDCEnum.ClientMode.fapi1;
        private const OAuth2AndOIDCEnum.ClientMode Fapi2 = OAuth2AndOIDCEnum.ClientMode.fapi2;
        private const OAuth2AndOIDCEnum.ClientMode Device = OAuth2AndOIDCEnum.ClientMode.device;
        private const OAuth2AndOIDCEnum.ClientMode FapiCiba = OAuth2AndOIDCEnum.ClientMode.fapi_ciba;

        /// <summary>
        /// **経路 × 証明 → 通す登録種別。** 表に無い組み合わせは、すべて拒否。
        /// </summary>
        /// <remarks>
        /// **E2E で守られている行には、そのテストの識別子を書いた。**
        /// **#245 の段階 1 で全 16 行を突き合わせ、空いていた 1 行（refresh_token × mTLS）を埋めた。**
        /// 一覧は `Tests/README.md` の「経路 × 証明の網羅」にある。
        ///
        /// mTLS の行は **net10.0 版だけ E2E で守られている**（net48 版は `-NetFxMtls` のときだけ。#226）。
        /// </remarks>
        private static readonly Rule[] Rules = new Rule[]
        {
            // 認可エンドポイントで発行する経路
            new Rule(Flow.Implicit,              Proof.Any,                 Normal),                  // 21-1.1
            new Rule(Flow.Hybrid,                Proof.Any,                 Normal),                  // FA-1.4

            // 認可コード : 証明によって、通す登録種別が変わる
            new Rule(Flow.AuthorizationCode,     Proof.ClientSecret,        Normal),                  // FA-1.1
            new Rule(Flow.AuthorizationCode,     Proof.ClientSecretAndPkce, Normal),                  // FA-1.3
            new Rule(Flow.AuthorizationCode,     Proof.PkcePlain,           Normal),                  // RT-220.2
            //   **PKCE だけ（クライアント認証なし）の行から fapi1 を外した（#500）。**
            //   FAPI 1.0 Advanced §5.2.2 の 16 はパブリック クライアントを認めず、14 はクライアント認証を MTLS か private_key_jwt に限る。
            //   #224 で「水準の大小」の比較を表に移したときに引き継いだ行で、意図の記録が無かった。
            new Rule(Flow.AuthorizationCode,     Proof.PkceS256,            Normal, Device),          // FA-3.1 / RT-500.1

            // **fapi2 を足した（#238）。** FAPI 2.0 はクライアント認証を
            //   MTLS か private_key_jwt に限っており、**fapi2 は client_secret を通さない**ので、
            //   ここを塞ぐと mTLS を使えない fapi2 のクライアントがトークンを取れない。
            //   この行に E2E が無かったため、元の実装から引き継いだ穴が残っていた。
            //
            //   **device を外した（#346）。** #224 で「水準の大小」の比較を表に移したときに入った行で、意図の記録が無かった。
            //   **device は、入力の乏しい機器のための登録**（RFC 8628）であり、秘密鍵を持たせて認可コードを使う理由が無い。
            //   **PKCE だけの行（上）の device は残す**（元の実装の例外措置で、FA-3.1 が守る）。
            new Rule(Flow.AuthorizationCode,     Proof.PrivateKeyJwt,       Normal, Fapi1, Fapi2),    // RT-238.4 / FA-3.2
            new Rule(Flow.AuthorizationCode,     Proof.Mtls,                Normal, Fapi1, Fapi2),    // FA-6.1（E2E の既定は net10.0 だけ。net48 は -NetFxMtls のとき。行は両版で効く）

            // **refresh_token : 証明によって、通す登録種別が変わる（#239 の段階 3）。**
            //   FAPI 1.0 Advanced / FAPI 2.0 は refresh token を禁じていない。
            //   以前は normal だけだったので、**fapi1 / fapi2 は refresh_token を受け取れず**
            //   （MayUse が false なので発行もされない）、期限が切れるたびに認可からやり直していた。
            //   **client_secret では開かない**（FAPI は秘密ベースの認証を認めない。認可コードの行と同じ）。
            //   **並び順が意味を持つ。** IsAllowed は最初に当たった行を使うので、
            //   Proof.Any の行より前に、証明を限る行を置く。
            new Rule(Flow.RefreshToken,          Proof.PrivateKeyJwt,       Normal, Fapi1, Fapi2),    // RT-239.5
            new Rule(Flow.RefreshToken,          Proof.Mtls,                Normal, Fapi1, Fapi2),    // FA-6.5
            //   **device を足した（#634）。** 以前は normal だけだったので、device の登録（RFC 8628）は、device の流れでも
            //   PKCE の流れでも refresh_token を受け取れなかった。**渡さない理由の記録は無く**、#224 で表に移す前の
            //   「refresh_token の経路は normal だけ（水準の数値）」を引き継いだ行だった。**RFC 8628 §3.5 は、トークンの応答を
            //   RFC 6749 §5.1 のとおりとし、refresh_token を任意とする**（禁じていない）。**入力の乏しい機器ほど、やり直しの手間が重い。**
            //   **秘密を持たない device の登録は、client_id だけで更新する**（`IsPublicClientForRefresh`。#506）。
            //   **公開クライアントの refresh_token は、入れ替え（#188）・DPoP の鍵の縛り（#311）・絶対の期限（#556）で守る**（RFC 9700 §4.14.2）。
            new Rule(Flow.RefreshToken,          Proof.Any,                 Normal, Device),          // FA-1.2 / RT-634.1

            // **client_credentials : 非対称の証明なら fapi2 にも開く（#424）。**
            //   **FAPI 2.0 Security Profile §5.3.2.1 の NOTE 2 は、この文書の要件（§5.3.2.1）が
            //   client credentials grant のような他の grant にも使えるように組み立ててあるとする。**
            //   **ただし、詳しい安全性の分析を経たのは認可コードと CIBA の流れだけ**、という注意も添えている
            //   （他の grant を使う配備は、そのことを踏まえる）。
            //   **一般の要件のうち、認証の方法（6：MTLS か private_key_jwt）は、この表で証明を限って守る**
            //   （client_secret の fapi2 は、従来どおり unauthorized_client）。
            //   **`aud` を issuer だけにする（8）・受ける alg（§5.4.1）は、クライアント認証の段で fapi2 に掛かる。**
            //   **送信者の拘束（4・5）は、fapi2 の登録では項目によらず強制する**（#429。`CmnEndpoints.CheckSenderConstraint`。
            //   #424 の時点では、認可コードと同じく登録の項目（`dpop_bound_access_tokens` など。#346）に任せていた）。
            //   **認可エンドポイントの規定（§5.3.2.2：PAR・PKCE・redirect_uri）は、このグラントには掛からない。**
            //   **以前は normal だけだった**ので、FAPI 2.0 の RP として登録したクライアントが使えず、
            //   **適合性テストの fapi_client_credentials_grant は normal の登録で回していた**（#416）。
            //   **fapi1 には開けない**（FAPI 1.0 Advanced は認可コードの流れを前提にする。#424 の範囲は fapi2）。
            //   **並び順が意味を持つ**（refresh_token の行と同じ。証明を限る行を、Proof.Any の行より前に置く）。
            new Rule(Flow.ClientCredentials,     Proof.PrivateKeyJwt,       Normal, Fapi2),           // RT-424.1
            new Rule(Flow.ClientCredentials,     Proof.Mtls,                Normal, Fapi2),           // RT-424.2（E2E の既定は net10.0 だけ）
            new Rule(Flow.ClientCredentials,     Proof.Any,                 Normal),                  // FA-1.1 / RT-424.3

            // 上記以外のグラント : 証明によらず normal だけ
            new Rule(Flow.ResourceOwnerPassword, Proof.Any,                 Normal),                  // FA-1.1 / 21-1.1
            new Rule(Flow.JwtBearer,             Proof.Any,                 Normal),                  // EX-7

            // バックチャネル
            //   **fapi_ciba は、クライアント認証を MTLS か private_key_jwt に限る（#501）。**
            //   FAPI-CIBA §5.2.2 は FAPI 1.0 Advanced §5.2.2 を取り込み、その 14 が方法を限る。以前は Proof.Any で、client_secret も通していた。
            //   /ciba_authz でも、同じ表で証明を確かめる（`CmnCibaEndpoint.ReceiveCibaRequest`）。
            new Rule(Flow.Ciba,                  Proof.PrivateKeyJwt,       FapiCiba),                // EX-8 / RT-501.1
            new Rule(Flow.Ciba,                  Proof.Mtls,                FapiCiba),                // RT-461.2（tls_client_auth の fapi_ciba）
            new Rule(Flow.DeviceAuthZ,           Proof.Any,                 Normal, Device)           // FA-4.1
        };

        #endregion

        #region 判定

        /// <summary>この登録種別に、この経路を許すか</summary>
        /// <param name="clientMode">登録種別</param>
        /// <param name="flow">経路</param>
        /// <param name="proof">その要求で証明したこと</param>
        /// <returns>許すなら true</returns>
        public static bool IsAllowed(OAuth2AndOIDCEnum.ClientMode clientMode, Flow flow, Proof proof)
        {
            Rule rule = ClientModePolicy.Rules.FirstOrDefault(
                x => x.Flow == flow && (x.Proof == Proof.Any || x.Proof == proof));

            return rule != null && rule.Allowed.Contains(clientMode);
        }

        /// <summary>この登録種別が、どれかの経路で、この証明を許すか（#504）</summary>
        /// <param name="clientMode">登録種別</param>
        /// <param name="proof">その要求で証明したこと</param>
        /// <returns>どれかの経路で `IsAllowed` が通すなら true</returns>
        /// <remarks>
        /// **経路（グラント）の無い口**（`/revoke`・`/introspect`）**で、クライアント認証の証明を登録種別と突き合わせるために使う**（#504）。
        /// **表の行の許す範囲の和集合**である — **トークンを取れる証明なら、取り消し・照会もできる。**
        /// **緩い方に効くのは、証明を問わない（`Proof.Any`）行**である（normal の Implicit・Hybrid など、device のデバイス フロー）。
        /// **FAPI の種別（fapi1・fapi2・fapi_ciba）を `Proof.Any` の行に入れると、この 2 つの口でも秘密の認証が通るようになる。**
        /// </remarks>
        public static bool IsAllowedOnAnyFlow(OAuth2AndOIDCEnum.ClientMode clientMode, Proof proof)
        {
            foreach (Flow flow in Enum.GetValues(typeof(Flow)))
            {
                if (ClientModePolicy.IsAllowed(clientMode, flow, proof))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>この登録種別が、この経路を（何かの証明で）使えるか</summary>
        /// <param name="clientMode">登録種別</param>
        /// <param name="flow">経路</param>
        /// <returns>どれかの行が通すなら true</returns>
        /// <remarks>
        /// **証明が分かる前に、見込みの無い要求を断るために使う**（#224 の段階 2）。
        /// ・認可エンドポイント / /ciba_authz : 利用者に操作させた後で拒否しない
        /// ・refresh_token : 使えない資格情報を渡さない
        /// 通すかどうかの最終的な判定は、トークンを出す時点で IsAllowed が行う。
        /// </remarks>
        public static bool MayUse(OAuth2AndOIDCEnum.ClientMode clientMode, Flow flow)
        {
            return ClientModePolicy.Rules.Any(
                x => x.Flow == flow && x.Allowed.Contains(clientMode));
        }

        /// <summary>登録種別の文字列（client_mode）を解釈する</summary>
        /// <param name="clientModeString">登録の値</param>
        /// <param name="clientMode">登録種別（解釈できなければ normal。使わないこと）</param>
        /// <returns>既知の値なら true</returns>
        /// <remarks>
        /// **既知のどれにも当たらない値（空・書き間違い）は、不正な登録として扱う**（#224 の段階 2）。
        /// 以前は fapi2 とみなしていた（初期値が fapi2 のまま残っていた）。
        /// 「一番厳しい種別」に倒す作りは、種別が増えると意味が変わるため、やめた。
        ///
        /// なお、**client_mode を書いていない登録は normal**（Helper.GetClientMode の既定値）で、ここには来ない。
        /// </remarks>
        public static bool TryParse(string clientModeString, out OAuth2AndOIDCEnum.ClientMode clientMode)
        {
            foreach (OAuth2AndOIDCEnum.ClientMode mode in
                new OAuth2AndOIDCEnum.ClientMode[] { Normal, Fapi1, Fapi2, Device, FapiCiba })
            {
                if (clientModeString == mode.ToStringByEmit())
                {
                    clientMode = mode;
                    return true;
                }
            }

            clientMode = Normal;
            return false;
        }

        /// <summary>登録された種別で、この経路を（何かの証明で）使えるか</summary>
        /// <param name="clientModeString">登録の値（client_mode）</param>
        /// <param name="flow">経路</param>
        /// <returns>使えるなら true。既知でない登録値なら false</returns>
        public static bool MayUse(string clientModeString, Flow flow)
        {
            return ClientModePolicy.TryParse(clientModeString, out OAuth2AndOIDCEnum.ClientMode clientMode)
                && ClientModePolicy.MayUse(clientMode, flow);
        }

        #endregion
    }
}
