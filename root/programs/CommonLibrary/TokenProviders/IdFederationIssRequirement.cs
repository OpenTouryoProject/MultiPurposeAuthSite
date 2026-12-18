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
//* クラス名        ：IdFederationIssRequirement
//* クラス日本語名  ：ID 連携（OIDC）の上流が、認可応答に iss を返すか（RFC 9207 §2.4）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規（#549）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Threading.Tasks;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Public.Str;

namespace MultiPurposeAuthSite.TokenProviders
{
    /// <summary>
    /// ID 連携（OIDC）の上流が、**認可応答に `iss` を返すか**を決める（RFC 9207 §2.4。#549）。
    /// </summary>
    /// <remarks>
    /// **RFC 9207 §2.4 は、`iss` を返すと（設定か、上流のメタデータで）分かっている上流からの、
    /// `iss` の無い応答を断ることを求める（MUST）。**
    /// **以前は `iss` が無ければ照合を飛ばしていた**（#549）。
    ///
    /// | 順 | 決め方 | |
    /// |---|---|---|
    /// | 1 | **上流の登録の設定**（`require_authorization_response_iss`。単数キーは `IdFederationRequireAuthorizationResponseIss`） | **書いてあれば従う**（false なら、広告していても求めない） |
    /// | 2 | **上流の Discovery の `authorization_response_iss_parameter_supported`** | **true なら求める**（RFC 9207 §3。省けば false） |
    /// | 3 | どちらも分からない（Discovery を読めない・`issuer` が違う） | **求めない**（従来どおり。上流の Discovery が一時的に落ちただけで、サインインを止めない） |
    ///
    /// **Discovery は `iss` の無い応答が来たときだけ読む**（`iss` が在れば、照合だけで済む）。
    /// **読んだ結果は控える**（読めた結果は 1 時間、読めなかった結果は 1 分）。
    /// **Open棟梁 の部品（`RemoteJwkSetStore`）は Discovery の JSON を渡す口を持たない**ので、ここで読む
    /// （**取りに行く HttpClient は、部品と同じ共有の `OAuth2AndOIDCClient.HttpClient`**。プロキシの組は `ProxyForIdFederation`。#406）。
    /// **Discovery の `issuer` が上流の登録の `issuer` と違えば、使わない**（部品の `ResolveJwksUriAsync` と同じ）。
    /// </remarks>
    public static class IdFederationIssRequirement
    {
        /// <summary>Discovery の項目名（RFC 9207 §3）</summary>
        public const string MetadataName = "authorization_response_iss_parameter_supported";

        /// <summary>読めた結果を控える秒数</summary>
        private const int CacheSeconds = 3600;

        /// <summary>読めなかった結果を控える秒数</summary>
        private const int FailureCacheSeconds = 60;

        /// <summary>Discovery の URL ごとの控え（広告の値・期限）</summary>
        private static readonly ConcurrentDictionary<string, Tuple<bool?, DateTimeOffset>> Cache
            = new ConcurrentDictionary<string, Tuple<bool?, DateTimeOffset>>();

        /// <summary>この上流の応答に `iss` を求めるか</summary>
        /// <param name="upstream">上流の登録</param>
        /// <returns>求めるなら true</returns>
        public static async Task<bool> RequiresAsync(IdFederationUpstream upstream)
        {
            if (upstream == null)
            {
                return false;
            }

            if (upstream.RequireAuthorizationResponseIss.HasValue)
            {
                //  **設定が先**（Discovery を読みに行かない）。
                return upstream.RequireAuthorizationResponseIss.Value;
            }

            return IdFederationIssRequirement.Decide(
                null, await IdFederationIssRequirement.AdvertisedAsync(upstream));
        }

        /// <summary>設定と広告から決める</summary>
        /// <param name="configured">上流の登録の設定（未設定は null）</param>
        /// <param name="advertised">Discovery の広告（分からなければ null）</param>
        /// <returns>求めるなら true</returns>
        public static bool Decide(bool? configured, bool? advertised)
        {
            if (configured.HasValue)
            {
                return configured.Value;
            }

            return advertised.HasValue && advertised.Value;
        }

        /// <summary>Discovery の JSON から、広告の値を読む</summary>
        /// <param name="discovery">Discovery の JSON（null 可）</param>
        /// <param name="expectedIssuer">上流の登録の `issuer`</param>
        /// <returns>広告の値（**`issuer` が違う・空・JSON が無ければ null**。項目が無い・真偽でなければ false）</returns>
        public static bool? ReadAdvertised(JObject discovery, string expectedIssuer)
        {
            if (discovery == null || string.IsNullOrEmpty(expectedIssuer))
            {
                return null;
            }

            JToken issuer = discovery["issuer"];

            if (issuer == null || issuer.Type != JTokenType.String
                || !string.Equals((string)issuer, expectedIssuer, StringComparison.Ordinal))
            {
                return null;
            }

            JToken supported = discovery[IdFederationIssRequirement.MetadataName];

            //  **省けば false**（RFC 9207 §3）。**真偽でない値も false**（広告とは読まない）。
            return supported != null && supported.Type == JTokenType.Boolean && (bool)supported;
        }

        /// <summary>上流の Discovery の広告を読む（控え付き）</summary>
        /// <param name="upstream">上流の登録</param>
        /// <returns>広告の値（分からなければ null）</returns>
        private static async Task<bool?> AdvertisedAsync(IdFederationUpstream upstream)
        {
            string url = IdFederationJwks.DiscoveryUrl(upstream);

            if (string.IsNullOrEmpty(url) || !UriOperator.IsHttpsOrLoopback(url))
            {
                return null;
            }

            Tuple<bool?, DateTimeOffset> cached;
            string cacheKey = url + " " + upstream.Issuer;

            if (IdFederationIssRequirement.Cache.TryGetValue(cacheKey, out cached)
                && DateTimeOffset.UtcNow < cached.Item2)
            {
                return cached.Item1;
            }

            bool? advertised = null;

            try
            {
                HttpClient client = OAuth2AndOIDCClient.HttpClient;

                if (client != null)
                {
                    using (HttpResponseMessage response = await client.GetAsync(url).ConfigureAwait(false))
                    {
                        if (response.IsSuccessStatusCode)
                        {
                            string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                            advertised = IdFederationIssRequirement.ReadAdvertised(
                                IdFederationIssRequirement.TryParse(json), upstream.Issuer);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                //  **読めなければ「分からない」**（従来どおり通す）。**理由を残す。**
                Logging.MyOperationTrace(
                    "The discovery of the upstream could not be read. (" + ex.GetType().Name + ")");
                advertised = null;
            }

            IdFederationIssRequirement.Cache[cacheKey] = Tuple.Create(advertised,
                DateTimeOffset.UtcNow.AddSeconds(advertised.HasValue
                    ? IdFederationIssRequirement.CacheSeconds : IdFederationIssRequirement.FailureCacheSeconds));

            return advertised;
        }

        /// <summary>JSON を読む（読めなければ null）</summary>
        /// <param name="json">文字列</param>
        /// <returns>JObject</returns>
        private static JObject TryParse(string json)
        {
            try
            {
                return JToken.Parse(json) as JObject;
            }
            catch (Exception)
            {
                return null;
            }
        }
    }
}
