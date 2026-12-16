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
//* クラス名        ：SigningKeysTests
//* クラス日本語名  ：署名の鍵（証明書）
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/11/02  玄人 幸道         新規作成（#324）
//*  2026/11/06  玄人 幸道         自分の証明書を、サーバ側のキー（RsaCerFilePath ほか）で読むことを足した（#339）
//*  2026/12/16  玄人 幸道         RSA の鍵を alg ごとに分けたこと、署名できる鍵だけを引く ForSigning、同じ pfx の判定を足した（#571）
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

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// SigningKeys.Entry の *.cer の経路（E2E の通しでは通らない）。
    /// **使い捨ての証明書を作って確かめる。**
    /// </summary>
    public class SigningKeysTests : IDisposable
    {
        private const string Password = "unit-test-only";

        private readonly string _dir = Path.Combine(Path.GetTempPath(), "mpas-ut-" + Guid.NewGuid().ToString("N"));

        /// <summary>設定（テストの中で書き足して、入れ直す）</summary>
        private readonly Dictionary<string, string> _config;

        /// <summary>RSA と ES256 の証明書を作り、設定に入れる</summary>
        public SigningKeysTests()
        {
            Directory.CreateDirectory(this._dir);

            Dictionary<string, string> config = this._config = new Dictionary<string, string>
            {
                { "RsaPfxPassword", Password },
                { "Ps256PfxPassword", Password },
                { "EcdsaPfxPassword", Password },
                //  **`JwkSet.json` の無い配備**（検証は証明書に落ちる）。
                { "JwkSetFilePath", Path.Combine(this._dir, "no-such-JwkSet.json") }
            };

            using (RSA rsa = RSA.Create(2048))
            {
                this.Write(config, "Rsa", new CertificateRequest("CN=ut-rsa", rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }

            //  **PS256 は RS256 と別の鍵**（RFC 8725 §3.1。#571）。**以前のキー（SpRp_*）は無い**ので、サーバ側のキーに書く。
            //  **RS384・RS512・PS384・PS512 は設定しない**（鍵の無い alg）。
            using (RSA rsa = RSA.Create(2048))
            {
                this.Write(config, "Ps256", new CertificateRequest("CN=ut-ps256", rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
                config["Ps256CerFilePath"] = config["SpRp_Ps256CerFilePath"];
                config.Remove("SpRp_Ps256CerFilePath");
            }

            using (ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                this.Write(config, "Ecdsa", new CertificateRequest("CN=ut-ec", ec, HashAlgorithmName.SHA256));
            }

            TestConfig.Set(config);
        }

        /// <summary>後片付け</summary>
        public void Dispose()
        {
            Directory.Delete(this._dir, true);
        }

        /// <summary>*.cer と *.pfx で、同じ kid の JWK になる</summary>
        [Theory]
        [InlineData("RS256")]
        [InlineData("PS256")]
        [InlineData("ES256")]
        [Basis("設計：SigningKeys.Entry.HashAlgorithmName のコメント（食い違うと、載っていない kid で署名する）")]
        public void cerとpfxで同じkidのJWKになる(string alg)
        {
            SigningKeys.Entry entry = SigningKeys.Of(alg);

            JObject fromCer = entry.JwkFromCer();
            JObject fromPfx = entry.JwkFromPfx();

            Assert.False(string.IsNullOrEmpty((string)fromCer["kid"]));
            Assert.Equal((string)fromPfx["kid"], (string)fromCer["kid"]);
        }

        /// <summary>*.pfx で署名したものを、*.cer で検証できる</summary>
        [Theory]
        [InlineData("RS256")]
        [InlineData("PS256")]
        [InlineData("ES256")]
        [Basis("RFC 7515 §5.2（JWS の検証）")]
        public void pfxで署名したものをcerで検証できる(string alg)
        {
            SigningKeys.Entry entry = SigningKeys.Of(alg);

            string jwt = entry.CreateJwsFromPfx().Create("{\"sub\":\"ut\"}");

            Assert.True(entry.CreateJwsFromCer().Verify(jwt));
        }

        /// <summary>改ざんしたものは、*.cer の検証で落ちる</summary>
        [Theory]
        [InlineData("RS256")]
        [InlineData("ES256")]
        [Basis("RFC 7515 §5.2（JWS の検証）")]
        public void 改ざんしたものはcerの検証で落ちる(string alg)
        {
            SigningKeys.Entry entry = SigningKeys.Of(alg);

            string[] parts = entry.CreateJwsFromPfx().Create("{\"sub\":\"ut\"}").Split('.');
            string other = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"sub\":\"other\"}"))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');

            Assert.False(entry.CreateJwsFromCer().Verify(parts[0] + "." + other + "." + parts[2]));
        }

        /// <summary>扱わない alg は引けない</summary>
        [Theory]
        [InlineData("none")]
        [InlineData("HS256")]
        [InlineData("")]
        [InlineData(null)]
        [Basis("RFC 8725 §3.1（使う alg を確かめる）")]
        public void 扱わないalgは引けない(string alg)
        {
            Assert.Null(SigningKeys.Of(alg));
        }

        /// <summary>kid が空でも、JWK Set に無くても、自分の証明書で検証する</summary>
        [Theory]
        [InlineData("RS256", "")]
        [InlineData("RS256", "unknown-kid")]
        [InlineData("ES256", "")]
        [InlineData("ES256", "unknown-kid")]
        [Basis("設計：CmnAccessToken.SelectJws のコメント（kid が空・JWK Set に無ければ、alg に対応する自分の証明書）")]
        public void kidを引けなければ自分の証明書で検証する(string alg, string kid)
        {
            SigningKeys.Entry entry = SigningKeys.Of(alg);

            Assert.True(CmnAccessToken.VerifySignature(SigningKeysTests.Sign(entry.CreateJwsFromPfx(), kid)));
        }

        /// <summary>別の鍵の署名は、kid を引けなくても通らない</summary>
        [Theory]
        [InlineData("RS256", "")]
        [InlineData("RS256", "unknown-kid")]
        [InlineData("ES256", "")]
        [InlineData("ES256", "unknown-kid")]
        [Basis("RFC 7515 §5.2（JWS の検証）")]
        public void 別の鍵の署名は通らない(string alg, string kid)
        {
            string pfx = Path.Combine(this._dir, "other.pfx");

            if (alg == "RS256")
            {
                using (RSA rsa = RSA.Create(2048))
                {
                    this.WriteOther(pfx, new CertificateRequest("CN=other", rsa,
                        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                }
            }
            else
            {
                using (ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                {
                    this.WriteOther(pfx, new CertificateRequest("CN=other", ec, HashAlgorithmName.SHA256));
                }
            }

            Assert.False(CmnAccessToken.VerifySignature(
                SigningKeysTests.Sign(JwsFactory.CreateFromPfx(alg, pfx, Password), kid)));
        }

        /// <summary>自分が発行しない alg は、ヘッダを書き換えても通らない</summary>
        [Theory]
        [InlineData("none")]
        [InlineData("HS256")]
        [Basis("RFC 8725 §3.1（使う alg を確かめる）")]
        public void 自分が発行しないalgは通らない(string alg)
        {
            string[] parts = SigningKeysTests.Sign(SigningKeys.Of("RS256").CreateJwsFromPfx(), "").Split('.');
            string header = SigningKeysTests.Base64Url("{\"alg\":\"" + alg + "\",\"kid\":\"\",\"typ\":\"JWT\"}");

            Assert.False(CmnAccessToken.VerifySignature(header + "." + parts[1] + "." + parts[2]));
        }

        /// <summary>サーバ側のキー（RsaCerFilePath ほか）が在れば、以前のキー（SpRp_*CerFilePath）より先に読む</summary>
        [Theory]
        [InlineData("RS256", "Rsa")]
        [InlineData("ES256", "Ecdsa")]
        [Basis("#339（自分の証明書は、*PfxFilePath と対になるサーバ側のキーで読む。SpRp_*CerFilePath はクライアント役の値）")]
        public void サーバ側のキーが在ればそちらを読む(string alg, string name)
        {
            string cer = this._config["SpRp_" + name + "CerFilePath"];

            //  **以前のキーは、別の鍵の証明書を指す**（読まれたら、下の検証が落ちる）。
            this._config[name + "CerFilePath"] = cer;
            this._config["SpRp_" + name + "CerFilePath"] = this.WriteOtherCer(name);
            TestConfig.Set(this._config);

            SigningKeys.Entry entry = SigningKeys.Of(alg);

            Assert.Equal(cer, entry.CerFilePath);
            Assert.True(entry.CreateJwsFromCer().Verify(entry.CreateJwsFromPfx().Create("{\"sub\":\"ut\"}")));
            Assert.False(entry.UsesLegacyCerFilePathKey);

            if (name == "Rsa")
            {
                Assert.Equal(cer, SigningKeys.RsaCerFilePath);
            }
        }

        /// <summary>サーバ側のキーが空なら、以前のキー（SpRp_*CerFilePath）を読み、起動時の警告の一覧に 1 回だけ載る</summary>
        [Fact]
        [Basis("#339（配備済みの設定にはサーバ側のキーが無い。直さなくても動き、警告で知らせる）")]
        public void サーバ側のキーが空なら以前のキーを読み警告の一覧に載る()
        {
            Assert.Equal(this._config["SpRp_RsaCerFilePath"], SigningKeys.Of("RS256").CerFilePath);
            Assert.Equal(this._config["SpRp_RsaCerFilePath"], SigningKeys.RsaCerFilePath);
            Assert.True(SigningKeys.Of("RS256").UsesLegacyCerFilePathKey);

            //  **#571 で足した RSA の alg（PS256 など）には、以前のキーが無い**ので、載らない。設定に無い ES384・ES512 も載らない。
            Assert.False(SigningKeys.Of("PS256").UsesLegacyCerFilePathKey);
            Assert.Equal(new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("SpRp_RsaCerFilePath", "RsaCerFilePath"),
                new KeyValuePair<string, string>("SpRp_EcdsaCerFilePath", "EcdsaCerFilePath")
            }, SigningKeys.LegacyCerFilePathKeysStillUsed());
        }

        /// <summary>サーバ側のキーを書けば、以前のキーが残っていても、起動時の警告の一覧に載らない</summary>
        [Fact]
        [Basis("#339（SpRp_*CerFilePath は、クライアント役の値として残してよい）")]
        public void サーバ側のキーを書けば警告の一覧に載らない()
        {
            this._config["RsaCerFilePath"] = this._config["SpRp_RsaCerFilePath"];
            this._config["EcdsaCerFilePath"] = this._config["SpRp_EcdsaCerFilePath"];
            TestConfig.Set(this._config);

            Assert.Empty(SigningKeys.LegacyCerFilePathKeysStillUsed());
        }

        /// <summary>RSA の鍵は alg ごとに別で、JWK の alg はその alg になる</summary>
        [Fact]
        [Basis("RFC 8725 §3.1（1 つの鍵は 1 つの alg でだけ使う）・RFC 7517 §4.4 / #571")]
        public void RSAの鍵はalgごとに別でJWKのalgはそのalgになる()
        {
            JObject rs256 = SigningKeys.Of("RS256").JwkFromCer();
            JObject ps256 = SigningKeys.Of("PS256").JwkFromCer();

            Assert.Equal("RS256", (string)rs256["alg"]);
            Assert.Equal("PS256", (string)ps256["alg"]);
            Assert.Equal("PS256", (string)SigningKeys.Of("PS256").JwkFromPfx()["alg"]);
            Assert.NotEqual((string)rs256["kid"], (string)ps256["kid"]);
        }

        /// <summary>鍵を設定していない alg は引けず、署名できる alg の一覧に載らない</summary>
        [Fact]
        [Basis("#571（鍵を設定していない alg は、広告・登録・発行しない）")]
        public void 鍵を設定していないalgは引けず一覧に載らない()
        {
            Assert.Null(SigningKeys.Of("RS384"));
            Assert.Null(SigningKeys.Of("PS512"));
            Assert.False(SigningKeys.IsAvailable("RS384"));
            Assert.True(SigningKeys.IsAvailable("PS256"));
            Assert.Equal(new List<string> { "RS256", "PS256", "ES256" }, SigningKeys.AvailableAlgs);
        }

        /// <summary>証明書（*.cer）だけの alg は引けるが、署名できる alg の一覧には載らない</summary>
        [Fact]
        [Basis("#571（`CreateJwkSetJson` の構成は *.cer だけ。署名の鍵（*.pfx）が無ければ広告・発行しない）")]
        public void 証明書だけのalgは引けるが一覧に載らない()
        {
            this._config["Rs384CerFilePath"] = this._config["Ps256CerFilePath"];
            this._config["Ps256CerFilePath"] = "";
            this._config["Ps256PfxFilePath"] = "";
            this._config["Rs512CerFilePath"] = this.WriteOtherCer("Rsa");
            TestConfig.Set(this._config);

            Assert.NotNull(SigningKeys.Of("RS512"));
            Assert.False(SigningKeys.Of("RS512").CanSign);
            Assert.False(SigningKeys.IsAvailable("RS512"));
            //  **署名する呼び出し元が使う口は、証明書だけの alg を返さない**（`CreateJwsFromPfx` の例外にしない。#571）。
            Assert.Null(SigningKeys.ForSigning("RS512"));
            Assert.NotNull(SigningKeys.ForSigning("RS256"));
            Assert.Equal(new List<string> { "RS256", "ES256" }, SigningKeys.AvailableAlgs);
        }

        /// <summary>同じ鍵を 2 つの alg に設定すると、その組を返す</summary>
        [Fact]
        [Basis("RFC 8725 §3.1（1 つの鍵は 1 つの alg でだけ使う）/ #571")]
        public void 同じ鍵を2つのalgに設定するとその組を返す()
        {
            Assert.Empty(SigningKeys.KeysSharedAcrossAlgs());

            this._config["Ps256PfxFilePath"] = this._config["RsaPfxFilePath"];
            this._config["Ps256PfxPassword"] = this._config["RsaPfxPassword"];
            this._config["Ps256CerFilePath"] = this._config["SpRp_RsaCerFilePath"];
            TestConfig.Set(this._config);

            Assert.Equal(new List<string> { "RS256 / PS256" }, SigningKeys.KeysSharedAcrossAlgs());
        }

        /// <summary>同じ署名の鍵（*.pfx）を 2 つの alg に設定すると、証明書（*.cer）が無くても、その組を返す</summary>
        [Fact]
        [Basis("RFC 8725 §3.1（1 つの鍵は 1 つの alg でだけ使う）/ #571")]
        public void 同じpfxを2つのalgに設定すると証明書が無くてもその組を返す()
        {
            this._config["Ps256PfxFilePath"] = this._config["RsaPfxFilePath"];
            this._config["Ps256PfxPassword"] = this._config["RsaPfxPassword"];
            this._config["Ps256CerFilePath"] = "";
            TestConfig.Set(this._config);

            Assert.Equal(new List<string> { "RS256 / PS256" }, SigningKeys.KeysSharedAcrossAlgs());
        }

        /// <summary>RS256 の鍵を設定していなければ、SAML2 の証明書のパスは空（例外にしない）</summary>
        [Fact]
        [Basis("設計：SigningKeys.RsaCerFilePath の remarks（RS256 の鍵を設定していなければ空。#571 より前と同じ値） / #571")]
        public void RS256の鍵が無ければSAMLの証明書のパスは空()
        {
            this._config["RsaPfxFilePath"] = "";
            this._config["RsaCerFilePath"] = "";
            this._config["SpRp_RsaCerFilePath"] = "";
            TestConfig.Set(this._config);

            Assert.Null(SigningKeys.Of("RS256"));
            Assert.Equal("", SigningKeys.RsaCerFilePath);
        }

        /// <summary>別の鍵の証明書（*.cer）を書く</summary>
        /// <param name="name">Rsa / Ecdsa</param>
        /// <returns>パス</returns>
        private string WriteOtherCer(string name)
        {
            string path = Path.Combine(this._dir, name + "-other.cer");

            if (name == "Rsa")
            {
                using (RSA rsa = RSA.Create(2048))
                using (X509Certificate2 cert = new CertificateRequest("CN=ut-rsa-other", rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
                {
                    File.WriteAllBytes(path, cert.Export(X509ContentType.Cert));
                }
            }
            else
            {
                using (ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                using (X509Certificate2 cert = new CertificateRequest("CN=ut-ec-other", ec,
                    HashAlgorithmName.SHA256).CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
                {
                    File.WriteAllBytes(path, cert.Export(X509ContentType.Cert));
                }
            }

            return path;
        }

        /// <summary>kid を入れて署名する</summary>
        /// <param name="jws">JWS</param>
        /// <param name="kid">kid</param>
        /// <returns>JWT</returns>
        private static string Sign(JWS jws, string kid)
        {
            if (jws is JWS_RSA)
            {
                ((JWS_RSA)jws).JWSHeader.kid = kid;
            }
            else
            {
                ((JWS_ECDSA)jws).JWSHeader.kid = kid;
            }

            return jws.Create("{\"sub\":\"ut\"}");
        }

        /// <summary>base64url</summary>
        /// <param name="value">文字列</param>
        /// <returns>base64url</returns>
        private static string Base64Url(string value)
        {
            return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(value))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <summary>別の鍵を *.pfx に書く</summary>
        /// <param name="path">パス</param>
        /// <param name="request">CertificateRequest</param>
        private void WriteOther(string path, CertificateRequest request)
        {
            using (X509Certificate2 cert = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
            {
                File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx, Password));
            }
        }

        /// <summary>証明書をファイルに書いて、設定に入れる</summary>
        private void Write(Dictionary<string, string> config, string name, CertificateRequest request)
        {
            using (X509Certificate2 cert = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
            {
                string pfx = Path.Combine(this._dir, name + ".pfx");
                string cer = Path.Combine(this._dir, name + ".cer");

                File.WriteAllBytes(pfx, cert.Export(X509ContentType.Pfx, Password));
                File.WriteAllBytes(cer, cert.Export(X509ContentType.Cert));

                config[name + "PfxFilePath"] = pfx;
                config["SpRp_" + name + "CerFilePath"] = cer;
            }
        }
    }
}
