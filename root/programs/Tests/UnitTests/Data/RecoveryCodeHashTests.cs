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
//* クラス名        ：RecoveryCodeHashTests
//* クラス日本語名  ：2FA の回復コードのハッシュ（CmnUserStore・SecretHasher）の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規作成（#564）
//*  2026/12/18  玄人 幸道         本番の回数は設定を本番の配備に替えて測り、IsDebug の配備の 1,000 回も測る（#575）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using MultiPurposeAuthSite;
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Password;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Data
{
    /// <summary>
    /// 2FA の回復コードは、PBKDF2 のハッシュ（`SecretHasher`。Open棟梁 の `GetPasswordHashV3`）にして保管する（ASVS 5.0.0 6.5.2。#564）。
    /// **`CmnUserStore` は internal なので、`UserStoreCore`（Identity の口）を通して測る。**
    /// **保管の中身は外から見えない**ので、mem の保管で測る（回復コードでサインインすることは E2E の `RT-294.9`、同時に送って 1 回だけ使えることは `RT-316.3`）。
    /// </summary>
    public class RecoveryCodeHashTests : IDisposable
    {
        /// <summary>保管の行の名前（`CmnUserStore` の `InternalLoginProvider`・`RecoveryCodeTokenName`）</summary>
        private const string Provider = "[AspNetUserStore]";

        /// <summary>保管の行の名前</summary>
        private const string Name = "RecoveryCodes";

        /// <summary>設定（mem）</summary>
        public RecoveryCodeHashTests()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "EnableAdministrationOfUsersAndRoles", "true" }
            });
        }

        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>保管（Identity の口）</summary>
        private readonly UserStoreCore Store = new UserStoreCore();

        /// <summary>CancellationToken</summary>
        private static readonly CancellationToken None = CancellationToken.None;

        /// <summary>利用者（保管には入れない。回復コードは利用者の物に載る）</summary>
        /// <returns>ApplicationUser</returns>
        private static ApplicationUser NewUser()
        {
            return ApplicationUser.CreateUser("u" + Guid.NewGuid().ToString("N"), "u@example.com", true);
        }

        /// <summary>作ったコードは、平文ではなくハッシュで保管し、10 件を数える</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.5.2 / #564")]
        public async Task 回復コードは平文で保管しない()
        {
            ApplicationUser user = RecoveryCodeHashTests.NewUser();
            string[] codes = Enumerable.Range(0, 10).Select(i => "CODE" + i + "-ABCDE").ToArray();

            await this.Store.ReplaceCodesAsync(user, codes, None);

            string stored = await this.Store.GetTokenAsync(user, Provider, Name, None);

            Assert.All(codes, code => Assert.DoesNotContain(code, stored));
            Assert.All(stored.Split(';'), hashed => Assert.True(SecretHasher.IsHashedSecret(hashed)));
            Assert.Equal(10, await this.Store.CountCodesAsync(user, None));

            //  **10 件が列（2000 文字）に入る**（DDL の幅。#564）
            Assert.True(stored.Length <= 2000, "保管の長さ " + stored.Length);
        }

        /// <summary>コードはハッシュで照合して 1 回だけ使え、ほかのコードは使えるまま</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.5.2 / #316 / #564")]
        public async Task ハッシュで照合して1回だけ使える()
        {
            ApplicationUser user = RecoveryCodeHashTests.NewUser();

            await this.Store.ReplaceCodesAsync(user, new[] { "AAAAA-11111", "BBBBB-22222", "CCCCC-33333" }, None);

            Assert.False(await this.Store.RedeemCodeAsync(user, "ZZZZZ-99999", None));
            Assert.False(await this.Store.RedeemCodeAsync(user, "", None));
            Assert.Equal(3, await this.Store.CountCodesAsync(user, None));

            Assert.True(await this.Store.RedeemCodeAsync(user, "BBBBB-22222", None));
            Assert.False(await this.Store.RedeemCodeAsync(user, "BBBBB-22222", None));
            Assert.Equal(2, await this.Store.CountCodesAsync(user, None));

            Assert.True(await this.Store.RedeemCodeAsync(user, "AAAAA-11111", None));
            Assert.True(await this.Store.RedeemCodeAsync(user, "CCCCC-33333", None));
            Assert.Equal(0, await this.Store.CountCodesAsync(user, None));
        }

        /// <summary>平文で保管したコード（#564 の前に作ったもの）は照合に使わず、数えず、使ったときに捨てる</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.5.2 / #564")]
        public async Task 平文で保管したコードは使えない()
        {
            ApplicationUser user = RecoveryCodeHashTests.NewUser();

            //  **直す前の保管の形**（平文を ; でつなぐ）に、ハッシュを 1 つ混ぜる
            await this.Store.SetTokenAsync(user, Provider, Name,
                "PLAIN-11111;PLAIN-22222;" + SecretHasher.HashSecrets(new[] { "HASHED-3333" })[0], None);

            Assert.Equal(1, await this.Store.CountCodesAsync(user, None));
            Assert.False(await this.Store.RedeemCodeAsync(user, "PLAIN-11111", None));

            Assert.True(await this.Store.RedeemCodeAsync(user, "HASHED-3333", None));
            Assert.DoesNotContain("PLAIN", await this.Store.GetTokenAsync(user, Provider, Name, None) ?? "");
        }

        /// <summary>ハッシュは PBKDF2-HMAC-SHA512・210,000 回（IsDebug の配備は 1,000 回）で、組のコードは共通のソルト、組ごとにソルトが違い、形の違うものは受けない</summary>
        [Fact]
        [Basis("ASVS 5.0.0 6.5.2 / OpenTouryo#830 / #564")]
        public void ハッシュはPBKDF2で組ごとのソルト()
        {
            //  **本番の配備（IsDebug でない）の回数を測る**（IsDebug の配備は 1,000 回。人の判断。#575）
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "sql" }, { "IsDebug", "false" } });

            string[] first = SecretHasher.HashSecrets(new[] { "SECRET-1111", "SECRET-2222" });
            string[] second = SecretHasher.HashSecrets(new[] { "SECRET-1111" });

            //  **形は PHC string format**（`$pbkdf2-sha512$i=210000$ソルト$ハッシュ`）
            Assert.All(first.Concat(second), h => Assert.StartsWith("$pbkdf2-sha512$i=210000$", h));

            //  **組のコードは共通のソルト**（照合の導出は 1 回）。**組ごとにソルトが違う**（同じ秘密でも別の文字列）
            Assert.Equal(first[0].Split('$')[3], first[1].Split('$')[3]);
            Assert.NotEqual(first[0], second[0]);

            Assert.Equal(1, SecretHasher.IndexOfSecret(first, "SECRET-2222"));
            Assert.Equal(0, SecretHasher.IndexOfSecret(second, "SECRET-1111"));
            Assert.Equal(-1, SecretHasher.IndexOfSecret(first, "SECRET-3333"));

            //  **形の違うもの**（平文・パスワードの `$0$`・null）は照合しない。位置は保つ
            Assert.Equal(-1, SecretHasher.IndexOfSecret(new[] { "SECRET-1111", "$0$.SECRET-1111", null }, "SECRET-1111"));
            Assert.Equal(2, SecretHasher.IndexOfSecret(new[] { "SECRET-1111", null, second[0] }, "SECRET-1111"));
            Assert.Equal(-1, SecretHasher.IndexOfSecret(first, null));
            Assert.Equal(-1, SecretHasher.IndexOfSecret(null, "SECRET-1111"));

            //  **IsDebug の配備（mem のストア）は、部品の下限の 1,000 回**（人の判断。#575）
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
            string[] debug = SecretHasher.HashSecrets(new[] { "SECRET-1111" });
            Assert.StartsWith("$pbkdf2-sha512$i=1000$", debug[0]);
            Assert.Equal(0, SecretHasher.IndexOfSecret(debug, "SECRET-1111"));
        }
    }
}
