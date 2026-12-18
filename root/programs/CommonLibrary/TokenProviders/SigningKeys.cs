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
//* クラス名        ：SigningKeys
//* クラス日本語名  ：この認可サーバが署名に使う鍵（alg → 鍵）の表
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/02  玄人 幸道         新規（#129 の段階 3 / D-9）
//*  2026/10/13  玄人 幸道         設定キーを自前のものに分け、旧キーも読む（#290）
//*  2026/10/20  玄人 幸道         任意のパスの .cer から検証鍵を作る口を追加（#307 の段階 4）
//*  2026/10/21  玄人 幸道         RSA の公開鍵のパラメタから検証する JWS を作る口を追加（#308 の段階 1）
//*  2026/11/06  玄人 幸道         自分の証明書を、サーバ側のキー（RsaCerFilePath ほか）で読む。空なら SpRp_*CerFilePath（#339）
//*  2026/12/16  玄人 幸道         RSA の鍵を alg ごとに分け、鍵を設定していない alg を扱わないようにした。起動のときに JWK の alg を照合させる口（UseOneAlgPerJwk）と、署名できる鍵だけを引く口（ForSigning）を足し、同じ鍵の判定で pfx も見るようにした（RFC 8725 §3.1。#571）
//**********************************************************************************

using System.Collections.Generic;
using System.Security.Cryptography;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Public.Security.Jwt;
using Touryo.Infrastructure.Public.Util;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// この認可サーバが署名に使う鍵の表（#129 の段階 3 / D-9）。
    /// </summary>
    /// <remarks>
    /// **alg から鍵への対応は、ここだけが持つ。**
    ///
    /// | 使う側 | 何を引くか |
    /// |---|---|
    /// | 発行（`CmnAccessToken.SelectJwsForSigning`） | `CreateJwsFromPfx` ＋ `JwkFromPfx`（`kid` 用） |
    /// | 検証・証明書（`CmnAccessToken.SelectJwsFromCertificate`） | `CreateJwsFromCer` |
    /// | JWK Set の生成（`CommandLineTools/CreateJwkSetJson`） | `JwkFromCer`（`JwsFactory.SupportedAlgs` を回す） |
    ///
    /// **alg → JWS の class の対応と、扱う alg の一覧は Open棟梁 の `JwsFactory` が持つ**（#294）。
    /// **ここに残るのは「どの設定キーの鍵を使うか」**（配備の決め）である。
    ///
    /// **散っていると、JWK Set に載っていない鍵で署名していても気付けない**（D-9）。
    /// **`CreateJwkSetJson` はこのファイルをソース参照している**（`Compile Include` の `Link`）ので、
    /// **アプリが署名に使う鍵が、そのまま `jwkcerts` に載る。**
    ///
    /// **このファイルは `MultiPurposeAuthSite.Co.Config` を参照しない。**
    /// 参照すると、ソース参照している `CreateJwkSetJson` が CommonLibrary ごと必要になる。
    /// 設定は `GetConfigParameter` で直に引く（`Config` / `CmnClientParams` と同じ流儀）。
    ///
    /// **1 つの鍵は、1 つの alg でだけ使う**（RFC 8725 §3.1 の MUST。#571）。**RSA も alg ごとに鍵を分ける。**
    ///
    /// | alg | 設定キー（pfx・パスワード・cer） |
    /// |---|---|
    /// | `RS256` | `RsaPfxFilePath`・`RsaPfxPassword`・`RsaCerFilePath`（空なら `SpRp_RsaCerFilePath`） |
    /// | `RS384` / `RS512` | `Rs384PfxFilePath` ほか / `Rs512PfxFilePath` ほか |
    /// | `PS256` / `PS384` / `PS512` | `Ps256PfxFilePath` ほか / `Ps384PfxFilePath` ほか / `Ps512PfxFilePath` ほか |
    /// | `ES256` / `ES384` / `ES512` | `EcdsaPfxFilePath` ほか / `Ecdsa384PfxFilePath` ほか / `Ecdsa512PfxFilePath` ほか（曲線が alg に紐づく） |
    ///
    /// **以前（#129 の段階 3・4）は、RSA の 6 つの alg を同じ 1 本の鍵で使っていた**（`jwks_uri` には `alg`=RS256 の JWK 1 件）。
    /// **PS256・RS384 などで署名した `id_token` が、JWK の `alg`（RFC 7517 §4.4）と食い違っていた**（#571）。
    ///
    /// **鍵を設定していない alg は、扱わない**（`Of` が null を返す。署名の鍵（*.pfx）が無ければ、広告・登録・発行しない）。
    /// **広告・登録・発行の一覧は `AvailableAlgs`**（`JwsFactory.SupportedAlgs` のうち、鍵の在るもの）。
    /// **#571 より前の構成ファイルには `RS256` と `ES*` の鍵しか無い**ので、RS384・RS512・PS* は鍵を足すまで使えない。
    /// **同じ鍵を 2 つの alg に設定していないか**は、`KeysSharedAcrossAlgs` で確かめる（起動の確かめ・`CreateJwkSetJson`）。
    /// </remarks>
    public class SigningKeys
    {
        #region Entry

        /// <summary>alg 1 つ分の鍵</summary>
        public class Entry
        {
            #region mem & prop & constructor

            /// <summary>設定キー名（署名に使う *.pfx のパス）</summary>
            private readonly string _pfxFilePathKey;

            /// <summary>設定キー名（*.pfx のパスワード）</summary>
            private readonly string _pfxPasswordKey;

            /// <summary>設定キー名（検証に使う *.cer のパス）</summary>
            /// <remarks>
            /// **サーバ側のキー（`RsaCerFilePath` など。`*PfxFilePath` と対になる）を読む**（#339）。
            /// **空なら `_legacyCerFilePathKey`（`SpRp_*CerFilePath`）を読む。**
            ///
            /// **相手（上流）の証明書は、別のキーで持つ**
            /// （`IdFederationOidcCerFilePath` / `IdFederationSaml2CerFilePath`。#286 / #289）。
            /// </remarks>
            private readonly string _cerFilePathKey;

            /// <summary>設定キー名（*.cer のパス。以前のキー。無ければ null）</summary>
            /// <remarks>
            /// **以前は `SpRp_*CerFilePath` を、この配備の証明書として読んでいた**（#290）。
            /// **あれは Open棟梁 のクライアント役のキー**（`CmnClientParams`。相手の証明書）で、
            /// 自分の値として使い回すと、認可サーバ兼クライアントの配備で相手の値を置けなくなる
            /// （Open棟梁 の Framework/ANALYSIS.md 8.1。#339）。
            /// **配備済みの設定ファイルには、サーバ側のキーが無い**ので、空ならこちらを読む（**設定を直さなくても動く**）。
            /// </remarks>
            private readonly string _legacyCerFilePathKey;

            /// <summary>EC の曲線とダイジェスト（RSA のときは未使用）</summary>
            private readonly JWS_ECDSA.ES _es;

            /// <summary>alg（RS256 / RS384 / RS512 / ES256 / ES384 / ES512）</summary>
            public string Alg { get; private set; }

            /// <summary>RSA の鍵か</summary>
            public bool IsRsa
            {
                get { return JwsFactory.GetKty(this.Alg) == JwtConst.RSA; }
            }

            /// <summary>Constructor（RSA）</summary>
            /// <param name="alg">alg</param>
            /// <param name="pfxFilePathKey">設定キー名（*.pfx のパス）</param>
            /// <param name="pfxPasswordKey">設定キー名（*.pfx のパスワード）</param>
            /// <param name="cerFilePathKey">設定キー名（*.cer のパス）</param>
            /// <param name="legacyCerFilePathKey">設定キー名（*.cer のパス。以前のキー。#571 で足した alg には無いので null）</param>
            internal Entry(string alg,
                string pfxFilePathKey, string pfxPasswordKey,
                string cerFilePathKey, string legacyCerFilePathKey)
            {
                this.Alg = alg;
                this._pfxFilePathKey = pfxFilePathKey;
                this._pfxPasswordKey = pfxPasswordKey;
                this._cerFilePathKey = cerFilePathKey;
                this._legacyCerFilePathKey = legacyCerFilePathKey;
            }

            /// <summary>Constructor（EC）</summary>
            /// <param name="alg">alg</param>
            /// <param name="es">JWS_ECDSA.ES</param>
            /// <param name="pfxFilePathKey">設定キー名（*.pfx のパス）</param>
            /// <param name="pfxPasswordKey">設定キー名（*.pfx のパスワード）</param>
            /// <param name="cerFilePathKey">設定キー名（*.cer のパス）</param>
            /// <param name="legacyCerFilePathKey">設定キー名（*.cer のパス。以前のキー）</param>
            internal Entry(string alg, JWS_ECDSA.ES es,
                string pfxFilePathKey, string pfxPasswordKey,
                string cerFilePathKey, string legacyCerFilePathKey)
            {
                this.Alg = alg;
                this._es = es;
                this._pfxFilePathKey = pfxFilePathKey;
                this._pfxPasswordKey = pfxPasswordKey;
                this._cerFilePathKey = cerFilePathKey;
                this._legacyCerFilePathKey = legacyCerFilePathKey;
            }

            #endregion

            #region 設定値

            /// <summary>署名に使う *.pfx のパス</summary>
            public string PfxFilePath
            {
                get { return GetConfigParameter.GetConfigValue(this._pfxFilePathKey); }
            }

            /// <summary>鍵（*.pfx か *.cer）を設定しているか</summary>
            /// <remarks>
            /// **設定していない alg は扱わない**（`SigningKeys.Of` が null を返す。#571）。
            /// **`CreateJwkSetJson` の構成には *.cer しか無い**ので、どちらかで足りる。署名できるかは `CanSign`。
            /// </remarks>
            public bool IsConfigured
            {
                get { return this.CanSign || !string.IsNullOrEmpty(this.CerFilePath); }
            }

            /// <summary>署名の鍵（*.pfx）を設定しているか</summary>
            public bool CanSign
            {
                get { return !string.IsNullOrEmpty(this.PfxFilePath); }
            }

            /// <summary>*.pfx のパスワード</summary>
            public string PfxPassword
            {
                get { return GetConfigParameter.GetConfigValue(this._pfxPasswordKey); }
            }

            /// <summary>検証に使う *.cer のパス</summary>
            /// <remarks>**サーバ側のキーが空なら、以前のキー（`SpRp_*CerFilePath`）を読む**（#339）。</remarks>
            public string CerFilePath
            {
                get
                {
                    string value = GetConfigParameter.GetConfigValue(this._cerFilePathKey);

                    return (string.IsNullOrEmpty(value) && this._legacyCerFilePathKey != null)
                        ? GetConfigParameter.GetConfigValue(this._legacyCerFilePathKey) : value;
                }
            }

            /// <summary>設定キー名（*.cer のパス）</summary>
            public string CerFilePathKey
            {
                get { return this._cerFilePathKey; }
            }

            /// <summary>設定キー名（*.cer のパス。以前のキー）</summary>
            public string LegacyCerFilePathKey
            {
                get { return this._legacyCerFilePathKey; }
            }

            /// <summary>以前のキー（`SpRp_*CerFilePath`）だけで、証明書を読んでいるか</summary>
            /// <remarks>起動時の警告に使う（`ProductionCheck`。#339）。</remarks>
            public bool UsesLegacyCerFilePathKey
            {
                get
                {
                    return this._legacyCerFilePathKey != null
                        && string.IsNullOrEmpty(GetConfigParameter.GetConfigValue(this._cerFilePathKey))
                        && !string.IsNullOrEmpty(GetConfigParameter.GetConfigValue(this._legacyCerFilePathKey));
                }
            }

            #endregion

            #region JWS

            /// <summary>署名する JWS を作る（*.pfx。秘密鍵が要る）</summary>
            /// <returns>JWS</returns>
            public JWS CreateJwsFromPfx()
            {
                return JwsFactory.CreateFromPfx(this.Alg, this.PfxFilePath, this.PfxPassword);
            }

            /// <summary>検証する JWS を作る（*.cer。公開鍵だけで足りる）</summary>
            /// <returns>JWS</returns>
            public JWS CreateJwsFromCer()
            {
                return JwsFactory.CreateFromCertificate(this.Alg, this.CerFilePath);
            }

            #endregion

            #region JWK

            /// <summary>*.pfx から JWK（公開鍵）を作る（`kid` を引くため）</summary>
            /// <returns>JWK</returns>
            public JObject JwkFromPfx()
            {
                if (this.IsRsa)
                {
                    // **RSA の kid は RS._256 で作る**（下の remarks）。
                    RsaPublicKeyConverter rpkc = new RsaPublicKeyConverter(JWS_RSA.RS._256);
                    return this.WithAlg(JsonConvert.DeserializeObject<JObject>(
                        rpkc.X509PfxToJwk(this.PfxFilePath, this.PfxPassword)));
                }

                EccPublicKeyConverter epkc = new EccPublicKeyConverter(this._es);
                return JsonConvert.DeserializeObject<JObject>(
                    epkc.X509PfxToJwk(this.PfxFilePath, this.PfxPassword, this.HashAlgorithmName));
            }

            /// <summary>*.cer から JWK（公開鍵）を作る（JWK Set に載せるため）</summary>
            /// <returns>JWK</returns>
            public JObject JwkFromCer()
            {
                if (this.IsRsa)
                {
                    // **RSA の kid は RS._256 で作る**（下の remarks）。
                    RsaPublicKeyConverter rpkc = new RsaPublicKeyConverter(JWS_RSA.RS._256);
                    return this.WithAlg(JsonConvert.DeserializeObject<JObject>(
                        rpkc.X509CerToJwk(this.CerFilePath)));
                }

                EccPublicKeyConverter epkc = new EccPublicKeyConverter(this._es);
                return JsonConvert.DeserializeObject<JObject>(
                    epkc.X509CerToJwk(this.CerFilePath));
            }

            /// <summary>RSA の JWK の `alg` を、この行の alg にする（#571）</summary>
            /// <param name="jwk">JWK（`RsaPublicKeyConverter` は `alg` を `RS256` で作る）</param>
            /// <returns>JWK</returns>
            /// <remarks>
            /// **`kid`（RFC 7638 の thumbprint）は kty / n / e から作り、`alg` を含まない**ので、`alg` を替えても `kid` は変わらない。
            /// **alg ごとに鍵が違うので、`kid` も alg ごとに違う**（同じ鍵を 2 つの alg に設定すると、同じ `kid` になる。`KeysSharedAcrossAlgs`）。
            /// </remarks>
            private JObject WithAlg(JObject jwk)
            {
                jwk[JwtConst.alg] = this.Alg;
                return jwk;
            }

            /// <summary>この alg のダイジェスト</summary>
            /// <remarks>
            /// **`kid` は、このダイジェストで作られる**（Open棟梁 の `*KeyConverter`。RFC 7638）。
            ///
            /// | | `kid` の材料 | |
            /// |---|---|---|
            /// | RSA | kty / n / e | **`RS._256` 固定で作る**（thumbprint のダイジェストは alg によらず SHA-256 にそろえる。鍵は alg ごとに違うので、`kid` も違う。#571） |
            /// | EC | crv / kty / x / y | **alg のダイジェストで作る。** 鍵そのものが曲線ごとに違うので、`kid` も違ってよい |
            ///
            /// **署名（`JwkFromPfx`）と JWK Set の生成（`JwkFromCer`）が同じ作り方をすること。**
            /// 食い違うと、**載っていない `kid` で署名する**ことになる。
            /// </remarks>
            public HashAlgorithmName HashAlgorithmName
            {
                get
                {
                    if (this.Alg.EndsWith("384")) { return System.Security.Cryptography.HashAlgorithmName.SHA384; }
                    if (this.Alg.EndsWith("512")) { return System.Security.Cryptography.HashAlgorithmName.SHA512; }

                    return System.Security.Cryptography.HashAlgorithmName.SHA256;
                }
            }

            #endregion
        }

        #endregion

        #region 表

        /// <summary>この認可サーバが署名に使う鍵（alg ごとの設定キー）</summary>
        /// <remarks>
        /// **広告・発行・検証が見る alg の一覧は `JwsFactory.SupportedAlgs`**（#294）。
        /// **この表は、その全部に鍵を持つこと**（**`Of` が null を返す alg を広告しない**）。
        /// **増やすときは E2E の `RT-129.2`（受けない alg の一覧）も直すこと**
        /// （黙って広がらないようにするため）。
        /// **鍵は alg ごとに別の設定キー**（RFC 8725 §3.1。#571）。**以前は RSA の 6 行が同じキーだった。**
        /// </remarks>
        private static readonly Entry[] _entries = new Entry[]
        {
            // RSA（**alg ごとに鍵を分ける**。#571。RS256 のキーは以前のまま）
            new Entry(JwtConst.RS256,
                "RsaPfxFilePath", "RsaPfxPassword", "RsaCerFilePath", "SpRp_RsaCerFilePath"),
            new Entry(JwtConst.RS384,
                "Rs384PfxFilePath", "Rs384PfxPassword", "Rs384CerFilePath", null),
            new Entry(JwtConst.RS512,
                "Rs512PfxFilePath", "Rs512PfxPassword", "Rs512CerFilePath", null),

            // RSA / RSASSA-PSS（#129 の段階 4。**鍵も RS* と分ける**。#571）
            new Entry(JwtConst.PS256,
                "Ps256PfxFilePath", "Ps256PfxPassword", "Ps256CerFilePath", null),
            new Entry(JwtConst.PS384,
                "Ps384PfxFilePath", "Ps384PfxPassword", "Ps384CerFilePath", null),
            new Entry(JwtConst.PS512,
                "Ps512PfxFilePath", "Ps512PfxPassword", "Ps512CerFilePath", null),

            // EC（**曲線が alg に紐づく**ので、鍵が 3 本に分かれる）
            new Entry(JwtConst.ES256, JWS_ECDSA.ES._256,
                "EcdsaPfxFilePath", "EcdsaPfxPassword", "EcdsaCerFilePath", "SpRp_EcdsaCerFilePath"),
            new Entry(JwtConst.ES384, JWS_ECDSA.ES._384,
                "Ecdsa384PfxFilePath", "Ecdsa384PfxPassword", "Ecdsa384CerFilePath", "SpRp_Ecdsa384CerFilePath"),
            new Entry(JwtConst.ES512, JWS_ECDSA.ES._512,
                "Ecdsa512PfxFilePath", "Ecdsa512PfxPassword", "Ecdsa512CerFilePath", "SpRp_Ecdsa512CerFilePath")
        };

        /// <summary>alg に対応する鍵を引く</summary>
        /// <param name="alg">alg</param>
        /// <returns>Entry（扱わない alg、鍵（*.pfx・*.cer）を設定していない alg なら null）</returns>
        /// <remarks>**鍵を設定していない alg を null にする**のは #571 から（発行・検証の呼び出し元は、もともと null を「扱わない」として扱う）。</remarks>
        public static Entry Of(string alg)
        {
            if (string.IsNullOrEmpty(alg))
            {
                return null;
            }

            foreach (Entry entry in SigningKeys._entries)
            {
                if (entry.Alg == alg)
                {
                    return entry.IsConfigured ? entry : null;
                }
            }

            return null;
        }

        /// <summary>alg に対応する、署名できる鍵を引く（#571）</summary>
        /// <param name="alg">alg</param>
        /// <returns>Entry（署名の鍵（*.pfx）を設定していない alg なら null）</returns>
        /// <remarks>
        /// **署名する呼び出し元は、`Of` ではなくこちらを使う**（`Of` は証明書（*.cer）だけの alg も返す。検証の控えに使うため）。
        /// **入口（登録・`CheckClientMode`）で断っていても、そこを通らない経路**（JARM のエラー応答・Back-Channel Logout の
        /// logout_token・#571 より前の登録）が在るので、**null で「扱わない」とし、`CreateJwsFromPfx` の例外にしない**（別モデルのレビューの指摘）。
        /// </remarks>
        public static Entry ForSigning(string alg)
        {
            Entry entry = SigningKeys.Of(alg);

            return (entry != null && entry.CanSign) ? entry : null;
        }

        /// <summary>この認可サーバが署名できる alg（鍵を設定したもの）か</summary>
        /// <param name="alg">alg</param>
        /// <returns>bool</returns>
        public static bool IsAvailable(string alg)
        {
            return SigningKeys.ForSigning(alg) != null;
        }

        /// <summary>この認可サーバが署名できる alg の一覧（#571）</summary>
        /// <remarks>
        /// **`JwsFactory.SupportedAlgs` のうち、鍵を設定したもの**（順も同じ。先頭が既定の `RS256`）。
        /// **Discovery の `id_token_signing_alg_values_supported`・`authorization_signing_alg_values_supported`、
        /// 登録の確かめ、発行の確かめ、管理画面の選択肢**が見る。
        /// **クライアントの鍵の alg（`dpop_signing_alg_values_supported` など）には使わない**（そちらは MPAS の鍵と関係しない）。
        /// </remarks>
        public static List<string> AvailableAlgs
        {
            get
            {
                List<string> algs = new List<string>();

                foreach (string alg in JwsFactory.SupportedAlgs)
                {
                    if (SigningKeys.IsAvailable(alg))
                    {
                        algs.Add(alg);
                    }
                }

                return algs;
            }
        }

        /// <summary>同じ鍵を、2 つ以上の alg に設定していないか（#571）</summary>
        /// <returns>同じ鍵の alg の組（「RS256 / PS256」の形。無ければ空）</returns>
        /// <remarks>
        /// **RFC 8725 §3.1 は、1 つの鍵を 1 つの alg でだけ使うことを求める。** 鍵は設定キーで分けたが、
        /// **同じ *.cer・*.pfx を 2 つのキーに書けば、同じ鍵を 2 つの alg で使える**ので、`kid`（鍵の thumbprint）で確かめる。
        /// **証明書（*.cer）と署名の鍵（*.pfx）の両方の `kid` を見る**（署名は pfx、JWK Set は cer から作る。cer だけを見ると、
        /// 同じ pfx を 2 つの alg に書いた構成を見逃す。別モデルのレビューの指摘）。
        /// 起動の確かめ（`ProductionCheck`）が警告し、`CreateJwkSetJson` が断る。**読めない鍵は飛ばす**（読めないことは別に分かる）。
        /// </remarks>
        public static List<string> KeysSharedAcrossAlgs()
        {
            Dictionary<string, List<string>> algsOfKid = new Dictionary<string, List<string>>();

            foreach (Entry entry in SigningKeys._entries)
            {
                HashSet<string> kids = new HashSet<string>();

                if (!string.IsNullOrEmpty(entry.CerFilePath))
                {
                    kids.Add(SigningKeys.KidOrNull(entry.JwkFromCer));
                }

                if (entry.CanSign)
                {
                    kids.Add(SigningKeys.KidOrNull(entry.JwkFromPfx));
                }

                foreach (string kid in kids)
                {
                    if (string.IsNullOrEmpty(kid))
                    {
                        continue;
                    }

                    if (!algsOfKid.ContainsKey(kid))
                    {
                        algsOfKid.Add(kid, new List<string>());
                    }

                    algsOfKid[kid].Add(entry.Alg);
                }
            }

            List<string> shared = new List<string>();

            foreach (List<string> algs in algsOfKid.Values)
            {
                if (algs.Count > 1)
                {
                    shared.Add(string.Join(" / ", algs));
                }
            }

            return shared;
        }

        /// <summary>JWK の alg と違う alg では、その JWK で検証しないようにする（起動のときに 1 回呼ぶ。#571）</summary>
        /// <remarks>
        /// **Open棟梁 の `JwsFactory.MatchJwkAlg` を true にする**（OpenTouryo#819。既定は false）。
        /// **`JwsFactory.CreateFromJwk` は、JWK の `alg`（RFC 7517 §4.4）がヘッダの alg と違えば null を返す**（RFC 8725 §3.1）。
        /// **JWK に `alg` が無ければ、従来どおり作る**（鍵の種類と長さは見る）。
        ///
        /// | 効く口 | 何が変わるか |
        /// |---|---|
        /// | この認可サーバが発行したトークンの検証（`CmnAccessToken.SelectJws`。access_token・`id_token_hint`・`/userinfo` など） | **RS256 の鍵（`kid`）で PS256 などを名乗るトークンを受けない**（#571 で鍵を alg ごとに分けたので、正しく発行したトークンは当たらない） |
        /// | クライアントの鍵（`CmnEndpoints.VerifyingJwsOf`） | 変わらない（`IsTheKeyAlg` が先に同じことを見る。#552） |
        /// | ID 連携の上流の JWK（`IdFederationJwks.KeyFromJwk`。RS256 に固定） | **上流の JWK の `alg` が RS256 でなければ使わない**（設定の証明書に倒す） |
        /// | Open棟梁 の部品の中（`CmnJwtToken`・`DPoPProof` など） | JWK の `alg` が在り、違えば検証しない |
        ///
        /// **プロセス全体に効く**（静的プロパティ）。**両版の起動（`Startup`・`Global.asax`）から呼ぶ。**
        /// </remarks>
        public static void UseOneAlgPerJwk()
        {
            JwsFactory.MatchJwkAlg = true;
        }

        /// <summary>JWK の kid（読めなければ null）</summary>
        /// <param name="jwk">JWK を作る処理</param>
        /// <returns>kid</returns>
        private static string KidOrNull(System.Func<JObject> jwk)
        {
            try
            {
                return (string)jwk()[JwtConst.kid];
            }
            catch
            {
                return null;
            }
        }

        /// <summary>この認可サーバの RSA の証明書（*.cer）のパス</summary>
        /// <remarks>
        /// **SAML2 のメタデータに載せる証明書**と、**自己テスト（SP 役）が応答を検証する証明書**（#339）。
        /// **`RS256` の行の鍵を使う**（#571 で RSA の鍵を alg ごとに分けた後も、SAML2 の署名は RS256 の鍵のまま）。
        /// **RS256 の鍵を設定していなければ空**（#571 より前と同じ値。`Of` が null を返すようになったので、例外にしない）。
        /// </remarks>
        public static string RsaCerFilePath
        {
            get
            {
                Entry entry = SigningKeys.Of(JwtConst.RS256);
                return (entry == null) ? "" : entry.CerFilePath;
            }
        }

        /// <summary>以前のキー（`SpRp_*CerFilePath`）だけで読んでいる証明書（起動時の警告に使う。#339）</summary>
        /// <returns>「以前のキー → サーバ側のキー」の一覧（重複なし。無ければ空）</returns>
        public static List<KeyValuePair<string, string>> LegacyCerFilePathKeysStillUsed()
        {
            List<KeyValuePair<string, string>> used = new List<KeyValuePair<string, string>>();

            foreach (Entry entry in SigningKeys._entries)
            {
                KeyValuePair<string, string> pair =
                    new KeyValuePair<string, string>(entry.LegacyCerFilePathKey, entry.CerFilePathKey);

                if (entry.UsesLegacyCerFilePathKey && !used.Contains(pair))
                {
                    used.Add(pair);
                }
            }

            return used;
        }

        #endregion
    }
}
