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
//* クラス名        ：IdFederationKeyTests
//* クラス日本語名  ：ID 連携の上流の id_token の検証鍵の作り方（IdFederationJwks.KeyFromJwk・KeyFromCertificate）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/16  玄人 幸道         新規作成（#573・#554）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using MultiPurposeAuthSite.TokenProviders;

using Newtonsoft.Json.Linq;

using Touryo.Infrastructure.Public.Security.Jwt;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// `IdFederationJwks.KeyFromJwk`・`KeyFromCertificate`（ID 連携の上流の id_token の検証鍵。#573・#554）
    /// </summary>
    /// <remarks>
    /// **E2E の上流（コンテナの MPAS・Keycloak）は 2048 ビットの鍵で署名する**ので、短い鍵の上流は作れない。ここで、鍵を作るところを測る。
    /// **短い鍵の判定は Open棟梁 の部品**（OpenTouryo#816）。**MPAS は、例外にせず null にする**（呼び出し側は、鍵が無いときと同じく断る。#358）。
    /// </remarks>
    public class IdFederationKeyTests
    {
        /// <summary>コンストラクタ（**使えない鍵の理由はログに書く**。ログは設定を読むので、設定を入れておく）</summary>
        public IdFederationKeyTests()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>RSA の公開鍵の JWK を作る</summary>
        private static JObject RsaJwk(RSA rsa)
        {
            RSAParameters p = rsa.ExportParameters(false);

            return new JObject()
            {
                { "kty", "RSA" },
                { "n", IdFederationKeyTests.Base64Url(p.Modulus) },
                { "e", IdFederationKeyTests.Base64Url(p.Exponent) }
            };
        }

        /// <summary>Base64url（パディング無し）</summary>
        private static string Base64Url(byte[] value)
        {
            return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <summary>RSA の鍵の自己署名の証明書（DER）を一時ファイルに書く</summary>
        private static string WriteCertificate(RSA rsa)
        {
            CertificateRequest req = new CertificateRequest(
                "CN=unit-573", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            string path = Path.Combine(Path.GetTempPath(), "unit-573-" + Guid.NewGuid().ToString("N") + ".cer");

            using (X509Certificate2 cert = req.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
            {
                File.WriteAllBytes(path, cert.RawData);
            }

            return path;
        }

        /// <summary>上流の JWK Set の鍵は、2048 ビット以上の RSA の鍵だけを使い、短い鍵・RSA でない鍵は null</summary>
        [Fact]
        [Basis("RFC 7518 §3.3 / OpenTouryo#816 / #554 / #573")]
        public void 上流のJWKは2048ビット以上のRSAの鍵だけを使う()
        {
            using (RSA weak = RSA.Create(1024))
            using (RSA strong = RSA.Create(2048))
            {
                Assert.Null(IdFederationJwks.KeyFromJwk(IdFederationKeyTests.RsaJwk(weak)));
                Assert.NotNull(IdFederationJwks.KeyFromJwk(IdFederationKeyTests.RsaJwk(strong)));
            }

            Assert.Null(IdFederationJwks.KeyFromJwk(new JObject() { { "kty", "EC" }, { "crv", "P-256" } }));
            Assert.Null(IdFederationJwks.KeyFromJwk(null));
        }

        /// <summary>上流の証明書は、2048 ビット以上の RSA の鍵だけを使い、短い鍵・読めない証明書は例外にせず null</summary>
        [Fact]
        [Basis("RFC 7518 §3.3 / OpenTouryo#816 / #554 / #573（設計：IdFederationJwks.KeyFromCertificate の remarks）")]
        public void 上流の証明書は2048ビット以上のRSAの鍵だけを使い例外にしない()
        {
            using (RSA weak = RSA.Create(1024))
            using (RSA strong = RSA.Create(2048))
            {
                string weakPath = IdFederationKeyTests.WriteCertificate(weak);
                string strongPath = IdFederationKeyTests.WriteCertificate(strong);

                try
                {
                    //  **部品は、短い鍵の証明書を例外で断る**（OpenTouryo#816。以前は、コントローラがこの例外をそのまま上げていた）。
                    Assert.Throws<ArgumentException>(() => new JWS_RS256_X509(weakPath, ""));

                    Assert.Null(IdFederationJwks.KeyFromCertificate(weakPath));
                    Assert.NotNull(IdFederationJwks.KeyFromCertificate(strongPath));
                }
                finally
                {
                    File.Delete(weakPath);
                    File.Delete(strongPath);
                }
            }

            //  **読めない証明書・空のパスも、例外にしない。**
            Assert.Null(IdFederationJwks.KeyFromCertificate(
                Path.Combine(Path.GetTempPath(), "unit-573-missing-" + Guid.NewGuid().ToString("N") + ".cer")));
            Assert.Null(IdFederationJwks.KeyFromCertificate(""));
            Assert.Null(IdFederationJwks.KeyFromCertificate(null));
        }
    }
}
